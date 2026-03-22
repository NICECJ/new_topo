1. # 📡 多模态网络模态统计上报系统使用说明

   本系统由两个组件组成：

   | 组件         | 文件                              | 功能                        |
   | ------------ | --------------------------------- | --------------------------- |
   | 采集端       | `modal_sniffer_tcpdump.py`        | 抓包 + 模态识别 + POST 汇总 |
   | Controller端 | `controller_modality_receiver.py` | 接收并存储模态统计          |

   ------

   # 🏗 一、系统架构

   ```
多模态网元 / 实验主机        │        │  tcpdump + 模态识别        ▼modal_sniffer_tcpdump.py        │        │  HTTP POST        ▼191.168.1.1:5010controller_modality_receiver.py        │        controller层▼modality_summaries.jsonl
   ```
   
   ------

   # ⚙️ 二、环境准备
   
   ## 1️⃣ Controller 端准备
   
   在 10.130.131.239 上安装依赖：
   
   ```
pip3 install flask
   ```

   ------

   ## 2️⃣ 采集端准备

   ```
   pip3 install requestssudo apt install tcpdump
   ```

   ⚠ 必须使用 `sudo` 运行抓包脚本。

   ------
   
   # 🚀 三、启动 Controller 接收端

   在 10.130.131.239 上运行：

   ```
python3 controller_modality_receiver.py \    --host 192.168.1.1 \    --port 5010 \    --out modality_summaries.jsonl
   ```

   启动成功后会看到：

   ```
   Receiver listening on http://192.168.1.1:5010Writing JSONL to: /path/to/modality_summaries.jsonl
   ```

   ------

   # 📡 四、启动采集端（抓包 + 上报）
   
   ## 最基础运行

   ```
sudo python3 modal_sniffer_tcpdump.py -i any
   ```

   默认会 POST 到：
   
   ```
http://192.168.1.1:5010/modality/summary
   ```

   ------

   ## 指定接口抓包

   ```
   sudo python3 modal_sniffer_tcpdump.py -i s1-eth1
   ```

   ------

   ## 指定源 IP 抓包

   ```
sudo python3 modal_sniffer_tcpdump.py \    -i any \    --bpf "src host 100.0.0.4"
   ```
   
   ------

   ## 每 10 个包上报一次

   ```
sudo python3 modal_sniffer_post_py38.py \    -i any \    --post-every 10
   ```

   ------

   # 📊 五、上报数据格式说明

   POST 的 JSON 示例：
   
   ```
{  "timestamp_utc": "2026-03-04T02:15:30Z",  "source_host": "p4",  "iface": "any",  "pcap_path": "/home/p4/pcap/any_1740000000.pcap",  "total_classified_packets": 1250,  "modality_counts": {    "IPv4": 800,    "IPv6": 120,    "MPLS": 200,    "GeoNetworking": 50,    "SCION": 60,    "Unknown": 20  },  "reason": "final"}
   ```

   ------
   
   # 📁 六、Controller 输出文件

   默认写入：

   ```
modality_summaries.jsonl
   ```

   格式：**每行一个 JSON**
   
   示例：

   ```
{"timestamp_utc": "...", "source_host": "...", ...}{"timestamp_utc": "...", "source_host": "...", ...}
   ```
   
   可用于：

   - 实验统计
- 论文图表
   - 后续分析

   ------
   
   # 🛑 八、常见问题

   ## 1️⃣ 端口 5000 被占用

   查看 5010端口进程：
   
   ```
lsof -i:5000
   ```

   杀掉该进程并重新启动：
   
   ```
kill -9 PID
   ```

   ------

   ## 2️⃣ POST 失败

   确认：
   
   - Controller 是否运行
- 防火墙是否开放 5010 端口
   - IP 是否正确

   ------
   
   ## 3️⃣ Permission denied

   必须使用：

   ```
   sudo python3 ...
   ```