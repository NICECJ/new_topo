#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import argparse, struct, threading, time, traceback
import nnpy
import requests
from p4utils.utils.sswitch_thrift_API import SimpleSwitchThriftAPI
import collections # 导入 collections 模块，用于 deque

# ==============================================================================
# 用户可配置参数
# ==============================================================================
# 指定当前监听的交换机ID。这个ID将用于在输出中标识信息。
# 如果您有多个交换机，并且希望区分它们的输出，可以在不同的终端运行此脚本，
# 并为每个实例设置不同的 MY_SWITCH_ID。
MY_SWITCH_ID = 1 # 默认设置为0，请根据您的实际交换机ID修改

# 链路总容量 (Mbps)。请根据您的实际网络环境设置。
TOTAL_LINK_CAPACITY_MBPS = 10 # 例如：10 Mbps

# 带宽统计时间窗口 (毫秒)。通常设置为1000ms (1秒)。
BANDWIDTH_WINDOW_MS = 1000
# ==============================================================================


# P4 digest 头部格式和长度
HDR_FMT_LE = "<iQiiQi"
HDR_LEN = 32

# P4 digest_up_data_t 结构字段名称
# 必须与 P4 代码中的 struct digest_up_data_t 字段顺序和类型匹配
FIELD_NAMES = [
    "single_hop_latency_ms",       # bit<32>
    "end_to_end_latency_ms",       # bit<32>
    "jitter_ms",                   # bit<32>
    "buffer_availability_ratio",   # bit<32>
    "packet_length",               # bit<32>
    "ingress_timestamp_ms",        # bit<32>
    "type",        # bit<32>
    "last_hop_switch_id",        # bit<32>
]
# 每个样本的字节数：6个 bit<32> 字段，每个4字节
SAMPLE_BYTES_DEFAULT = len(FIELD_NAMES) * 4 # 6 * 4 = 24

# 用于存储每个交换机的数据包历史记录
# key: device_id, value: collections.deque([(timestamp_ms, packet_length), ...])
packet_histories = {}
# 存储每个交换机上次计算的剩余带宽 (用于初始化或无数据时)
last_remaining_bandwidth_mbps = {}

# 用于存储每个交换机上一个数据包的单跳时延
# key: device_id, value: last_hop_latency_ms
last_hop_latency_ms = {}


def parse_header(raw: bytes):
    """解析 digest 通知头部"""
    if len(raw) < HDR_LEN:
        raise ValueError(f"notification too short: {len(raw)} < {HDR_LEN}")
    # topic, dev (device ID), ctx (context ID), list_id, buf_id, n (num samples)
    topic, dev, ctx, list_id, buf_id, n = struct.unpack(HDR_FMT_LE, raw[:HDR_LEN])
    return topic, dev, ctx, list_id, buf_id, n

def ack_buffer(api, ctx, list_id, buf_id):
    """确认接收 digest 缓冲区"""
    # 你的环境：只支持 ctx 版本
    api.client.bm_learning_ack_buffer(ctx, list_id, buf_id)
    return "ack(ctx)"

def parse_samples(body: bytes, n: int, sample_bytes: int):
    """解析 digest 样本数据"""
    expected = n * sample_bytes
    if expected != len(body) and n > 0:
        # 如果实际体长与预期不符，尝试根据实际体长和样本数重新计算样本大小
        # 这在P4结构发生变化但SAMPLE_BYTES_DEFAULT未更新时可能发生
        print(f"Warning: Expected body length {expected}B for {n} samples, but got {len(body)}B. Adjusting sample_bytes.")
        if n > 0:
            sample_bytes = len(body) // n
        else:
            return [] # n=0, no samples
            
    samples = []
    off = 0
    for _ in range(n):
        chunk = body[off: off + sample_bytes]
        off += sample_bytes
        # 将每个4字节的 chunk 解析为无符号32位整数 (大端序)
        words = [int.from_bytes(chunk[i:i+4], "big")
                 for i in range(0, len(chunk), 4)] # 确保按4字节步长解析
        samples.append(words)
    return samples

def fmt_record(words):
    """将解析出的数字列表格式化为字典"""
    vals = {}
    for i, name in enumerate(FIELD_NAMES):
        if i < len(words):
            vals[name] = words[i]
        else:
            vals[name] = None # 如果字段缺失
    
    # 如果有额外的未定义字段，也一并记录
    if len(words) > len(FIELD_NAMES):
        vals["extra_u32"] = words[len(FIELD_NAMES):]
    return vals

def calculate_remaining_bandwidth(device_id, current_timestamp_ms, packet_length):
    """
    计算指定设备ID的剩余带宽。
    使用滑动窗口机制。
    """
    if device_id not in packet_histories:
        packet_histories[device_id] = collections.deque()
        last_remaining_bandwidth_mbps[device_id] = TOTAL_LINK_CAPACITY_MBPS # 初始值

    # 添加当前数据包到历史记录
    packet_histories[device_id].append((current_timestamp_ms, packet_length))

    # 移除超出时间窗口的旧数据包
    window_start_time = current_timestamp_ms - BANDWIDTH_WINDOW_MS
    while packet_histories[device_id] and packet_histories[device_id][0][0] < window_start_time:
        packet_histories[device_id].popleft()

    # 如果窗口内没有数据包，则认为带宽完全可用
    if not packet_histories[device_id]:
        return TOTAL_LINK_CAPACITY_MBPS

    # 计算窗口内的总字节数
    total_bytes_in_window = sum(p_len for ts, p_len in packet_histories[device_id])

    # 计算实际时间窗口的持续时间 (从最早到最晚的数据包)
    # 避免除以零，如果所有包时间戳相同，则视为瞬时吞吐量为0
    actual_window_duration_ms = current_timestamp_ms - packet_histories[device_id][0][0]
    
    if actual_window_duration_ms <= 0: # 窗口内只有一个包，或所有包时间戳相同
        throughput_mbps = 0
    else:
        # 吞吐量 (Mbps) = (总字节数 * 8 比特/字节 * 1000 毫秒/秒) / (实际窗口持续时间(毫秒) * 1,000,000 比特/Mbps)
        throughput_mbps = (total_bytes_in_window * 8 * 1000) / (actual_window_duration_ms * 1_000_000)

    remaining_mbps = TOTAL_LINK_CAPACITY_MBPS - throughput_mbps
    if remaining_mbps < 0:
        remaining_mbps = 0 # 带宽不能为负

    last_remaining_bandwidth_mbps[device_id] = remaining_mbps
    return remaining_mbps


def worker(thrift_port: int, sample_bytes: int, my_switch_id: int):
    """
    监听指定 thrift 端口的 digest 消息，并处理。
    my_switch_id: 用户指定的交换机ID，用于输出标识。
    """
    api = SimpleSwitchThriftAPI(thrift_port)
    info = api.client.bm_mgmt_get_info()
    addr = info.notifications_socket
    print(f"[Switch {my_switch_id} @ {thrift_port}] notifications: {addr}")

    sub = nnpy.Socket(nnpy.AF_SP, nnpy.SUB)
    sub.setsockopt(nnpy.SUB, nnpy.SUB_SUBSCRIBE, b"") # 订阅所有主题
    sub.connect(addr)
    print(f"[Switch {my_switch_id} @ {thrift_port}] SUB connected. Waiting for digest... (Ctrl+C to exit)")

    while True:
        try:
            msg = sub.recv()
            if len(msg) < HDR_LEN:
                print(f"[Switch {my_switch_id} @ {thrift_port}] Tiny message ({len(msg)}B): 0x{msg.hex()}")
                continue

            topic, dev, ctx, list_id, buf_id, n = parse_header(msg)
            body = msg[HDR_LEN:]

            print(f"\n--- [Switch {my_switch_id} (dev{dev})] Digest Batch ---")
            print(f"  List ID: {list_id}, Num Samples: {n}, Total Bytes: {len(msg)}, Context: {ctx}, Buffer ID: {buf_id}")

            try:
                how = ack_buffer(api, ctx, list_id, buf_id)
                print(f"  ACK: {how} (OK)")
            except Exception as e:
                print(f"  ACK FAILED: {e} (ctx={ctx}, list={list_id}, buf={buf_id})")

            if n == 0:
                print(f"  (Empty batch)")
                continue

            # 调试：打印 body 的前 64B hex
            # print(f"  Body (hex)[:64]: {body[:64].hex()}")

            samples = parse_samples(body, n, sample_bytes)
            for i, words in enumerate(samples):
                rec = fmt_record(words)
                
                # --- 计算剩余带宽 ---
                current_timestamp_ms = rec.get("ingress_timestamp_ms")
                packet_length = rec.get("packet_length")

                if current_timestamp_ms is not None and packet_length is not None:
                    remaining_bw = calculate_remaining_bandwidth(dev, current_timestamp_ms, packet_length)
                    rec["remaining_bandwidth_Mbps"] = f"{remaining_bw:.2f}"
                else:
                    rec["remaining_bandwidth_Mbps"] = "N/A (missing packet_length or timestamp)"

                # --- 计算抖动 ---
                current_hop_latency_ms = rec.get("single_hop_latency_ms")
                jitter_ms = "N/A"  # 默认值

                if dev in last_hop_latency_ms and current_hop_latency_ms is not None:
                    # 计算抖动：当前单跳时延与上一个单跳时延的差值
                    jitter_ms = abs(current_hop_latency_ms - last_hop_latency_ms[dev])
                    rec["jitter_ms"] = jitter_ms  # 将计算出的抖动值赋值给 jitter_ms
                else:
                    rec["jitter_ms"] = "N/A" # 无法计算时，赋值为 "N/A"

                # 更新 last_hop_latency_ms 字典
                if current_hop_latency_ms is not None:
                    last_hop_latency_ms[dev] = current_hop_latency_ms


                print(f"  Sample[{i}]:")
                for field_name in FIELD_NAMES:
                    print(f"    {field_name}: {rec.get(field_name)}")
                
                print(f"    Remaining Bandwidth: {rec.get('remaining_bandwidth_Mbps')} Mbps")
                
                # 将数据传给控制器
                event = {
                    "switch_id": my_switch_id,          # 人为 ID（可选）
                    "device_id": dev,                   # BMv2 device id
                    "last_hop_switch_id": rec.get("last_hop_switch_id"),  # 上一跳交换机 ID
                    "timestamp_ms": current_timestamp_ms,

                    # INT 核心指标
                    "type":rec.get("type"),
                    "single_hop_latency_ms": rec.get("single_hop_latency_ms"),
                    "end_to_end_latency_ms": rec.get("end_to_end_latency_ms"),
                    "jitter_ms": rec.get("jitter_ms"),
                    "remaining_bandwidth_mbps": rec.get("remaining_bandwidth_Mbps"),

                    # 可选辅助字段
                    "packet_length": packet_length,
                }
                requests.post("http://192.168.1.1:8000/int", json=event, timeout=0.1)

                if "extra_u32" in rec:
                    print(f"    Extra U32: {rec['extra_u32']}")

            rem = len(body) % 4
            if rem:
                print(f"  Tail ({rem}B): 0x{body[-rem:].hex()}")

        except KeyboardInterrupt:
            print(f"\n[Switch {my_switch_id} @ {thrift_port}] Exiting.")
            break
        except Exception as e:
            print(f"[Switch {my_switch_id} @ {thrift_port}] [!] Error while handling message: {e}")
            traceback.print_exc()
            try:
                print(f"[Switch {my_switch_id} @ {thrift_port}] Raw body (hex): {msg[HDR_LEN:].hex()}")
            except Exception:
                pass
            time.sleep(0.1)

def main():
    ap = argparse.ArgumentParser("INT digest listener (BMv2 Thrift/nanomsg)")
    ap.add_argument("--thrift", type=int, nargs="+", required=True, help="Thrift ports, e.g. 9090 9091")
    ap.add_argument("--sample-bytes", type=int, default=SAMPLE_BYTES_DEFAULT, help=f"Bytes per sample (default {SAMPLE_BYTES_DEFAULT})")
    # 可以选择添加一个命令行参数来覆盖 MY_SWITCH_ID，但目前我们保持它在代码中指定
    # ap.add_argument("--switch-id", type=int, default=MY_SWITCH_ID, help="User-specified ID for this switch instance")
    args = ap.parse_args()

    ths = []
    for tp in args.thrift:
        # 将 MY_SWITCH_ID 传递给 worker 线程
        t = threading.Thread(target=worker, args=(tp, args.sample_bytes, MY_SWITCH_ID), daemon=True)
        t.start()
        ths.append(t)

    try:
        while any(t.is_alive() for t in ths):
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[!] All listeners stopped.")

if __name__ == "__main__":
    main()
