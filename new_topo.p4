// 边缘网元（有连接主机的网元） -- 需监测出口主机，自动清除所有头

#include <core.p4>
#include <v1model.p4>

//被以太网帧封装的模态的各类型（SCION是IP之上的，无需这个值）
const bit<16> TYPE_IPV4 = 0x0800;
const bit<16> TYPE_MPLS = 0x8847;
const bit<16> TYPE_IPV6 = 0x86DD;
const bit<16> TYPE_GEONETWORKING = 0x8947;
const bit<16> TYPE_SCION_EXPERIMENTAL = 0xBBCC; // 这是一个常见的实验性EtherType

const bit<16> SCION_UDP_DST_PORT = 50000;

//scion <v 4<v6<mpls = geo

#define CONST_MAX_PORTS 	32
#define CONST_MAX_LABELS 	10

// 类型定义（通用）
typedef bit<9>  port_t;         // 端口号类型
typedef bit<48> mac_addr_t;     // MAC地址类型
typedef bit<32> ipv4_addr_t;    // IPv4地址类型
typedef bit<128> ipv6_addr_t;      // IPv6地址是128位
typedef bit<48> geonet_addr_t;     // Geonetworking地址通常是48位或64位，这里我们假设为48位
typedef bit<20> mpls_label_t;
typedef bit<32> switch_id_t;    // 交换机ID类型

// 使用一个未被标准占用的实验性协议号,作为判断是否是第一次解析到ipv4，是-无int头，不是-有int头
const bit<8> PROTO_INT = 0xFD;

// SCION 标准使用的 UDP 端口（示例）
const bit<16> SCION_UDP_PORT = 50000;


/************* HEADER DEFINITIONS *************/
header ethernet_t {
    mac_addr_t dstAddr;
    mac_addr_t srcAddr;
    bit<16>    etherType; //被封装的模态类型
}

header udp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<16> length;
    bit<16> checksum;
}

// TCP（新增）
header tcp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<4>  res;
    bit<8>  flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

header ipv4_t {
    bit<4>  version;       
    bit<4>  ihl; 
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;           // 生存时间
    bit<8>  protocol;      // 协议号
    bit<16> hdrChecksum;  
    ipv4_addr_t srcAddr;   // 源IP
    ipv4_addr_t dstAddr;   // 目的IP
}

header ipv6_t {
    bit<4>  version;       
    bit<8>  trafficClass;  
    bit<20> flowLabel;     
    bit<16> payloadLength; 
    bit<8>  nextHeader;    // 下一个头部协议类型 (e.g., TCP=6, UDP=17, ICMPv6=58, 或扩展头部类型)
    bit<8>  hopLimit;      
    ipv6_addr_t srcAddr;   // 源IPv6地址
    ipv6_addr_t dstAddr;   // 目的IPv6地址
}

// 注意：MPLS是一个标签栈。每个MPLS头部代表栈中的一个标签。
// P4解析器通常会循环解析多个 mpls_t 头部，直到 's' (Bottom of Stack) 位为1。
header mpls_t {
    mpls_label_t label;         // MPLS标签
    bit<3>  tc;            // Traffic Class (以前称为Exp，用于QoS)
    bit<1>  s;             // Bottom of Stack (栈底标志位：1表示这是栈中最后一个标签，0表示后面还有标签)
    bit<8>  ttl;           
}

header geonet_common_header_t {
    bit<4>  nextHeader;     // 下一个头部类型 (e.g., BTP-A, BTP-B, GBC, GUC, GAC, LS)
    bit<4>  headerType;     // Geonetworking 头部类型 (e.g., Common Header, Basic Header, Long Position Header, Short Position Header)
    bit<8>  reserved;       // 保留字段，通常为0
    bit<8>  lifetime;       // 包的生命周期，单位通常是50ms
    bit<8>  headerLength;   // Geonetworking 头部总长度（包括 Common Header 和所有扩展头部）
    bit<16> transportLength; // 传输层载荷长度
    geonet_addr_t srcGeonetAddr; // 模拟 Geonetworking 源地址
    geonet_addr_t dstGeonetAddr; // 模拟 Geonetworking 目的地址， 假设 Geonetworking 头部中包含目的地址，这里只是一个示例，实际可能在其他Geonetworking扩展头部中
}

header scion_common_t {
    bit<4>  version;       // 当前版本是 0
    bit<4>  qos;           // QoS 字段
    bit<20> flow_id;       // 用于流区分
    bit<8>  next_header;   // 标识下一个头部 (如 Address Header 或 Payload)
    bit<8>  hdr_len;       // 头部长度 (以4字节为单位)
    bit<16> payload_len;   // 载荷长度
    bit<8>  path_type;     // 路径类型 (空路径、SCION路径等)
    bit<8>  dt;            // 地址类型标志 (Destination/Source Type)
    bit<20> reserved;      // 保留位
}

header scion_address_t {
    bit<64> dst_isd_as;    // 目的 ISD-AS
    bit<64> src_isd_as;    // 源 ISD-AS
    // 在真实场景中后面还有 Host 地址 (IP)，这里为了简化实验可以省略，或者留作扩展
}



// INT元数据头（记录全局信息，仅添加一次）
header int_meta_t {
    bit<32> total_length;   // INT头部总长度（字节）
    bit<8>  orig_protocol;  // 原始IP协议号（如ICMP=1）
    bit<32> first_ingress_timestamp; //第一个交换机的入口时间戳 -- 用于计算端到端时延。
    bit<32> last_ingress_timestamp; //最后一个交换机的入口时间戳 -- 用于计算端到端时延。
}

// 网络混淆元数据头部
header obfuscation_meta_t {
    bit<32> fake_ip;
    bit<16> fake_port;
}

// INT信息头（每跳交换机添加/更新的信息）
header int_header_t {
    switch_id_t switch_id;  // 交换机ID
    bit<32> ingress_timestamp;  // 入口时间戳（微秒级）
    bit<32> egress_timestamp;   // 出口时间戳（微秒级）
    bit<32> queue_occupancy;    // 队列占用（字节）
}

struct digest_up_data_t { //digest需要上报的信息
    bit<32> single_hop_latency; //单跳时延
    bit<32> end_to_end_latency; //端到端时延
    bit<32> jitter; //抖动
    bit<32> remaining_bandwidth; // 链路剩余可用带宽
    bit<32> buffer_availability_ratio; //缓冲区可用缓存容量比值

    bit<32> packet_length; // 当前数据包的长度
    bit<32> ingress_timestamp_ms; // 当前数据包的入口时间戳（毫秒级）
    bit<32> type; //模态类型
    bit<32> last_hop_switch_id;
}



// 辅助解析scion hop与MPLS标签
struct metadata {
    bit<8> mpls_label_count;       // 实际解析的MPLS标签数量
    bit<4> enclosing_protocol;      //1 - v4 ,2 - v6 ,3 - mpls, 4 - geo ,5 - scion
    digest_up_data_t digest_up_data; //用于digest上传的数据结构;
    bit<32> current_ingress_ts_ms; // 当前包的入口时间戳（毫秒级）
    bit<32> current_egress_ts_ms;  // 当前包的出口时间戳（毫秒级）
    bit<32> last_hop_switch_id;
}

struct headers {
    ethernet_t   ethernet;
    ipv4_t ipv4;
    udp_t udp;
    tcp_t tcp; // 新增tcp头
    scion_common_t scion_common;
    scion_address_t scion_address;

    mpls_t  mpls; //暂时只写一个mpls头
    ipv6_t ipv6;
    geonet_common_header_t geonet_common; // Geonetworking Common Header
    int_meta_t   int_meta;    // INT元数据（可选）
    int_header_t int_header;  // INT信息（可选）
}

/************* PARSER *************/
parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t std_meta) {

    state start {
        packet.extract(hdr.ethernet);
        // meta.current_scion_hop_idx = 0;
        meta.mpls_label_count = 0;
        meta.enclosing_protocol = 0; // 初始化为0
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            TYPE_MPLS: parse_mpls;
            TYPE_IPV6: parse_ipv6;
            TYPE_GEONETWORKING: parse_geonet_common;
            default: accept;
        }
    }

    state parse_ipv4 {
        meta.enclosing_protocol = 1;
        packet.extract(hdr.ipv4);

        transition select(hdr.ipv4.protocol) {
            17 : parse_udp; // udp协议
            6  : accept;    // TCP在本阶段不解析，保持为原始payload透传
            PROTO_INT : parse_int_mate_and_header; // 协议号是 INT，说明不是第一次，后面有 INT 头
            default   : accept;         // 是普通协议（ICMP/UDP等），说明是第一次，后面是 Payload
        }
    }
    
    state parse_int_mate_and_header {
        packet.extract(hdr.int_meta);
        packet.extract(hdr.int_header);
        transition select(hdr.int_meta.orig_protocol) {
            17: parse_udp_after_int;
            default: accept;
        }
    }

    state parse_udp_after_int {
        packet.extract(hdr.udp);
        transition select(hdr.udp.dstPort) {
            SCION_UDP_PORT: parse_scion;
            default: accept;
        }
    }

    state parse_tcp_after_int {
        packet.extract(hdr.tcp);
        transition accept;
    }

    state parse_ipv6 {
        meta.enclosing_protocol = 2;
        packet.extract(hdr.ipv6);
        packet.extract(hdr.ipv4);

        transition select(hdr.ipv4.protocol) {
            17        : parse_udp;
            6         : accept;         // TCP不解析，保持原始payload
            PROTO_INT : parse_int_meta;
            default   : accept;
        }
    }

    state parse_mpls {
        meta.enclosing_protocol = 3;
        packet.extract(hdr.mpls);
        packet.extract(hdr.ipv4);

        transition select(hdr.ipv4.protocol) {
            17        : parse_udp;
            6         : accept;         // TCP不解析，保持原始payload
            PROTO_INT : parse_int_meta;
            default   : accept;
        }
    }

    state parse_geonet_common {
        meta.enclosing_protocol = 4;
        packet.extract(hdr.geonet_common);
        packet.extract(hdr.ipv4);

        transition select(hdr.ipv4.protocol) {
            17        : parse_udp;
            6         : accept;         // TCP不解析，保持原始payload
            PROTO_INT : parse_int_meta;
            default   : accept;
        }
    }

    state parse_udp {
        packet.extract(hdr.udp);
        transition select(hdr.udp.dstPort) {
            SCION_UDP_PORT : parse_scion; // 如果端口是 50000，则是 SCION
            default : accept;
        }
    }

    // 新增 TCP 状态解析
    state parse_tcp {
        packet.extract(hdr.tcp);
        transition accept;
    }

    //TODO：有关scion的逻辑都是简化的，后续可能需要优化
     state parse_scion {
        meta.enclosing_protocol = 5;
        packet.extract(hdr.scion_common);
        packet.extract(hdr.scion_address);
        transition parse_int_meta;
     }

    state parse_int_meta {
        packet.extract(hdr.int_meta);
        transition parse_int_header;
    }

    state parse_int_header {
        packet.extract(hdr.int_header);
        transition select(hdr.int_meta.orig_protocol) {
            17: parse_udp_after_int;
            default: accept;
        }
    }
}

register<bit<32>>(1) last_packet_hop_latency; // 存储上一个包的单跳时延，用于计算抖动

/************* INGRESS PROCESSING *************/
control MyIngress(
    inout headers hdr,
    inout metadata meta,
    inout standard_metadata_t std_meta
) {

    action drop() {
        mark_to_drop(std_meta);
        exit;//隔离主机新增
    }

    // 混淆逻辑
    // 动作1: 将真实目的IP/端口映射为虚假值（部署在 S1）
    action act_obfuscate(ipv4_addr_t fake_ip, bit<16> fake_port) {
        hdr.ipv4.dstAddr = fake_ip;
        hdr.udp.dstPort = fake_port;
        // 注意：此处不修改校验和，需确保后续有 checksum 更新（见下方提示）
    }

    // 动作2: 将虚假目的IP/端口还原为真实值（部署在 S7）
    action act_deobfuscate(ipv4_addr_t real_ip, bit<16> real_port) {
        hdr.ipv4.dstAddr = real_ip;
        hdr.udp.dstPort = real_port;
    }

    action add_ipv4_header() {
        hdr.ipv6.setInvalid();
        hdr.mpls.setInvalid();
        hdr.geonet_common.setInvalid();
        hdr.scion_address.setInvalid();
        hdr.scion_common.setInvalid();
        hdr.udp.setInvalid();
        hdr.tcp.setInvalid();
        hdr.ethernet.etherType = TYPE_IPV4;
    }

    action add_ipv6_header(bit<128> dstAddr,bit<128> srcAddr) {
        hdr.ipv6.setValid();
        bit<16> current_len = (bit<16>)std_meta.packet_length;

        // IPv6 载荷 = 原来的 IP 包 (IPv4 header + payload) = current_len - 14
        hdr.ipv6.payloadLength = current_len - 14;

        // IPv6载荷仅在当前包确实带INT头时才增加29字节
        if (hdr.int_meta.isValid() && hdr.int_header.isValid()) {
            hdr.ipv6.payloadLength = hdr.ipv6.payloadLength + 29;
        }

        meta.enclosing_protocol = 2;
        hdr.ipv6.version       = 6;
        hdr.ipv6.trafficClass  = 0;
        hdr.ipv6.flowLabel     = 0;

        hdr.ipv6.nextHeader    = 4; // 4 代表 IPv4
        hdr.ipv6.hopLimit      = 64;
        hdr.ipv6.srcAddr       = srcAddr;
        hdr.ipv6.dstAddr       = dstAddr;
        hdr.ethernet.etherType = TYPE_IPV6;
        
        // hdr.ipv4.setInvalid();
        hdr.mpls.setInvalid();
        hdr.geonet_common.setInvalid();
        hdr.scion_common.setInvalid();
        hdr.scion_address.setInvalid();
    }

    action add_mpls_header(bit<20> tag) {
        meta.enclosing_protocol = 3;
        hdr.mpls.setValid();
        hdr.mpls.label = tag;
        hdr.mpls.s = 1; // 栈底为1，表示后面就是 IP 载荷了
        hdr.mpls.ttl = 64;
        
        //更新以太网类型为 MPLS
        hdr.ethernet.etherType = TYPE_MPLS; 

        // hdr.ipv4.setInvalid(); //IPv4 over MPLS
        hdr.ipv6.setInvalid();  //<-- 如果是 IPv4 over MPLS，保持 V6 invalid 即可
        hdr.geonet_common.setInvalid();
        hdr.scion_address.setInvalid();
        hdr.scion_common.setInvalid();
    }

    action add_geonet_header(geonet_addr_t dstGeonetAddr,geonet_addr_t srcGeonetAddr) {
        meta.enclosing_protocol = 4;
        hdr.geonet_common.setValid();
        hdr.geonet_common.srcGeonetAddr = srcGeonetAddr;
        hdr.geonet_common.dstGeonetAddr = dstGeonetAddr;
        // 更新前一个头部的EtherType
        hdr.ethernet.etherType = TYPE_GEONETWORKING;

        hdr.ipv6.setInvalid();
        hdr.mpls.setInvalid();
        hdr.scion_address.setInvalid();
    }

     action add_scion_udp_header( bit<64> scion_dst_isd, bit<64> scion_src_isd) {
        meta.enclosing_protocol = 5;

            hdr.ipv4.protocol = 17;
            hdr.ipv4.totalLen = hdr.ipv4.totalLen + 36;
            hdr.udp.setValid();
            hdr.udp.srcPort = 30041; // SCION 源端口
            hdr.udp.dstPort = 50000; // SCION 目的端口
            // UDP Length = UDP header(8) + SCION headers(28) + Original Payload
            hdr.udp.length = hdr.ipv4.totalLen - 20;
            hdr.udp.checksum = 0;
            hdr.scion_common.setValid();
            hdr.scion_common.version = 0;
            hdr.scion_common.hdr_len = 7;
            hdr.scion_common.next_header = 1; // 假设内部是 ICMP，或者填 253 (INT)

            // 这里的 payload_len 是 SCION 载荷长度
            hdr.scion_common.payload_len = hdr.udp.length - 8 - 12 - 16;
            hdr.scion_address.setValid();
            hdr.scion_address.dst_isd_as = scion_dst_isd;
            hdr.scion_address.src_isd_as = scion_src_isd;

        hdr.ethernet.etherType = TYPE_IPV4; // 这是一个 IPv4 包
        hdr.ipv6.setInvalid();
        hdr.mpls.setInvalid();
        hdr.geonet_common.setInvalid();
    }

    action int_add(switch_id_t sw_id) {

        // 保存原始IPv4协议类型（如UDP=17），用于出口交换机恢复
        bit<8> old_proto = hdr.ipv4.protocol;

        // 激活INT相关头部
        hdr.int_meta.setValid();
        hdr.int_header.setValid();

        // 设置INT元数据头
        hdr.int_meta.total_length = 29;  // INT头部总长度（int_meta + int_header）
        hdr.int_meta.orig_protocol = old_proto;  // 记录原始协议
        hdr.int_meta.first_ingress_timestamp = (bit<32>)(std_meta.ingress_global_timestamp >> 10); // 记录入口时间
        hdr.int_meta.last_ingress_timestamp = 0;  // 初始化最后一跳时间戳

        // 设置当前交换机的INT逐跳信息
        hdr.int_header.switch_id = sw_id;  // 当前交换机ID
        hdr.int_header.ingress_timestamp = (bit<32>)(std_meta.ingress_global_timestamp >> 10); // 当前入口时间
        hdr.int_header.egress_timestamp = 0;  // 出口时间稍后在egress阶段更新
        hdr.int_header.queue_occupancy = (bit<32>)std_meta.enq_qdepth;  // 当前队列深度

        // 修改IPv4协议字段为INT标识，表示后续需要解析INT头
        hdr.ipv4.protocol = PROTO_INT;

        // 更新IPv4总长度，增加INT头长度
        hdr.ipv4.totalLen = hdr.ipv4.totalLen + 29;
    }

    action int_update(switch_id_t sw_id) {
        // 更新INT头
	    meta.last_hop_switch_id = (bit<32>)hdr.int_header.switch_id;
        hdr.int_header.switch_id = sw_id;
        hdr.int_header.ingress_timestamp = (bit<32>)(std_meta.ingress_global_timestamp >> 10);
        hdr.int_header.queue_occupancy = (bit<32>)std_meta.enq_qdepth;
    }

    // INT更新并去除动作（出口交换机执行）
    // 功能：在最后一跳交换机更新INT逐跳信息，计算端到端时延，
    action int_update_and_remove(switch_id_t sw_id) {

        // 保存更新前的交换机ID，作为上一跳交换机ID
        meta.last_hop_switch_id = (bit<32>)hdr.int_header.switch_id;

        // 更新最后一跳交换机的INT逐跳信息
        hdr.int_header.switch_id = sw_id;
        hdr.int_header.ingress_timestamp = (bit<32>)(std_meta.ingress_global_timestamp >> 10);
        hdr.int_header.queue_occupancy = (bit<32>)std_meta.enq_qdepth;

        // 记录最后一个交换机的入口时间戳，并计算端到端时延
        hdr.int_meta.last_ingress_timestamp = (bit<32>)(std_meta.ingress_global_timestamp >> 10);
        meta.digest_up_data.end_to_end_latency =
            hdr.int_meta.last_ingress_timestamp - hdr.int_meta.first_ingress_timestamp;

        // 恢复原始IPv4协议字段（如UDP=17、TCP=6）
        hdr.ipv4.protocol = hdr.int_meta.orig_protocol;

        // 恢复原始IPv4总长度
        hdr.ipv4.totalLen = hdr.ipv4.totalLen - 29;

        // 若当前确实带有IPv6外层，再恢复其payloadLength
        if (hdr.ipv6.isValid()) {
            hdr.ipv6.payloadLength = hdr.ipv6.payloadLength - 29;
        }

        // 移除INT头部
        hdr.int_meta.setInvalid();
        hdr.int_header.setInvalid();
    }

     //计算数据动作
    action caculate_data(){
         // 读取上一个包的单跳时延 (由 Egress 写入 last_packet_hop_latency)
        bit<32> last_pkt_hop_latency_val = 0;
        last_packet_hop_latency.read(last_pkt_hop_latency_val, 0); // 修正为正确的read语法
        meta.digest_up_data.single_hop_latency = last_pkt_hop_latency_val; // 报告上一个包的单跳时延
        hdr.int_meta.total_length = hdr.int_meta.total_length + meta.digest_up_data.single_hop_latency;//累加单跳时延

        // 获取当前包的入口时间戳（毫秒级）
        bit<32> current_ingress_ts_ms = (bit<32>)(std_meta.ingress_global_timestamp >> 10);
        meta.current_ingress_ts_ms = current_ingress_ts_ms; //记录

        meta.digest_up_data.end_to_end_latency =  hdr.int_meta.total_length;

        // 队列容量
        meta.digest_up_data.buffer_availability_ratio = (bit<32>)std_meta.enq_qdepth;

        // 准备数据用于Python计算剩余带宽
        meta.digest_up_data.packet_length = (bit<32>)std_meta.packet_length;
        meta.digest_up_data.ingress_timestamp_ms = current_ingress_ts_ms; // 使用当前包的入口时间戳

        // 抖动字段在 P4 中不再计算，在 Python 中计算。
        meta.digest_up_data.jitter = 0;
        meta.digest_up_data.type = (bit<32>)meta.enclosing_protocol;
        meta.digest_up_data.last_hop_switch_id = (bit<32>)meta.last_hop_switch_id;
        // 发送 digest
        digest(1,meta.digest_up_data);

    }

     // 动作：IPv4 转发
    action ipv4_forward(port_t egress_port_id, mac_addr_t next_hop_mac, mac_addr_t router_mac) {
        if (hdr.ipv4.isValid()) {
            hdr.ipv4.ttl = hdr.ipv4.ttl - 1; 
           
            std_meta.egress_spec = egress_port_id; 
            hdr.ethernet.dstAddr = next_hop_mac; 
            hdr.ethernet.srcAddr = router_mac;   
        } 
    }

    // 动作：IPv6 转发
    action ipv6_forward(port_t egress_port_id, mac_addr_t next_hop_mac, mac_addr_t router_mac) {
        if (hdr.ipv6.isValid()) {
            hdr.ipv6.hopLimit = hdr.ipv6.hopLimit - 1; 
    
            std_meta.egress_spec = egress_port_id; 
            hdr.ethernet.dstAddr = next_hop_mac; 
            hdr.ethernet.srcAddr = router_mac;   
        } 
    }

    //为简化，只能处理一个mpls头
    action mpls_forward(port_t egress_port_id, mac_addr_t next_hop_mac, mac_addr_t router_mac,mpls_label_t mpls_label){
        if (hdr.mpls.isValid()) {
        hdr.mpls.ttl = hdr.mpls.ttl - 1; 
        hdr.mpls.label = mpls_label; 
        std_meta.egress_spec = egress_port_id; 
        hdr.ethernet.dstAddr = next_hop_mac; 
        hdr.ethernet.srcAddr = router_mac;   
        }
    }

    // 动作：Geonetworking 转发
    action geonet_forward(port_t egress_port_id, mac_addr_t next_hop_mac, mac_addr_t router_mac,geonet_addr_t dstGeonetAddr) {
        if (hdr.geonet_common.isValid()) {
            hdr.geonet_common.lifetime = hdr.geonet_common.lifetime - 1; 
            hdr.geonet_common.dstGeonetAddr = dstGeonetAddr; 

            std_meta.egress_spec = egress_port_id; 
            hdr.ethernet.dstAddr = next_hop_mac; 
            hdr.ethernet.srcAddr = router_mac;   
        }
    }

    //动作：SCION 转发
    action scion_forward(port_t egress_port_id, mac_addr_t next_hop_mac, mac_addr_t router_mac) {
        // if (hdr.scion_common.isValid() && hdr.scion_path.isValid()) {
            if (hdr.scion_address.isValid()) {
            std_meta.egress_spec = egress_port_id;
            hdr.ethernet.dstAddr = next_hop_mac;
            hdr.ethernet.srcAddr = router_mac;
        }
    }

    // === 表1：主机隔离表 (只看 IP) ===
    table host_acl_table {
        key = {
            hdr.ipv4.srcAddr : lpm; // 使用最长前缀匹配，方便封 /32 或 /24
        }
        actions = {
            drop;
            NoAction;
        }
        default_action = NoAction;
        size = 1024;
    }

    // === 表2：端口阻断表 (只看 UDP端口) ===
    table port_acl_table {
        key = {
            hdr.udp.dstPort : exact; // 使用精确匹配，直接指定端口号
        }
        actions = {
            drop;
            NoAction;
        }
        default_action = NoAction;
        size = 1024;
    }
    
    // === 表3： IP+端口精准过滤表(IP+端口) ===
    table ip_port_filter_table {
        key = {
            hdr.ipv4.srcAddr : lpm;   // 管理员指定的源IP
            hdr.udp.dstPort : exact;  // 管理员指定的目的端口
        }
        actions = {
            drop;
            NoAction;
        }
        size = 1024;
        default_action = NoAction();
    }

    // === 表4: 混淆表(仅在 S1 使用) ===
    table obfuscate_table {
        key = {
            hdr.ipv4.dstAddr : exact;   // 匹配原始目标IP
            hdr.udp.dstPort  : exact;   // 匹配原始目标端口
        }
        actions = {
            act_obfuscate;
            NoAction;
        }
        default_action = NoAction;
        size = 1024;
    }

    // === 表5: 还原表(仅在 S7 使用) ===
    table deobfuscate_table {
        key = {
            hdr.ipv4.dstAddr : exact;   // 匹配混淆后的虚假IP
            hdr.udp.dstPort  : exact;   // 匹配混淆后的虚假端口
        }
        actions = {
            act_deobfuscate;
            NoAction;
        }
        default_action = NoAction;
        size = 1024;
    }

    table up_digest_data_table{
        key = {}
        actions = {caculate_data;}
        default_action = caculate_data();
    }

    // INT操作
    table int_operation_table {
        key = {  hdr.ethernet.dstAddr : exact;}  // 精确匹配目的mac（指定需要测量的流量）
        actions = { int_add; int_update_and_remove; int_update ; caculate_data ;NoAction; }
        size = 1024;
        default_action = NoAction;  // 默认不操作
    }

    table add_v4_header_table{
        key = {
        hdr.ethernet.dstAddr  : exact;
        }
        actions = {
            add_ipv4_header;
        }
    }

    table add_v6_header_table{
        key = {
        hdr.ethernet.dstAddr: exact;
        }
        actions = {
            add_ipv6_header;
        }
    }

    table add_mpls_header_table{
        key = {
        hdr.ethernet.dstAddr : exact;
        }
        actions = {
            add_mpls_header;
        }
    }

    table add_geo_header_table{
        key = {
        hdr.ethernet.dstAddr : exact;
        }
        actions = {
            add_geonet_header;
        }
    }

    table add_scion_header_table{
        key = {
        hdr.ethernet.dstAddr : exact;
        }
        actions = {
            add_scion_udp_header;
        }
    }


    table ipv4_forward_table {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            ipv4_forward;
            drop;
        }
        default_action = drop;
        size = 1024;
    }

    
    table ipv6_forward_table {
        key = {
            hdr.ipv6.dstAddr: lpm;
        }
        actions = {
            ipv6_forward;
            drop;
        }
        default_action = drop;
        size = 1024;
    }

    table mpls_forward_table {
        key = {
            hdr.mpls.label: exact; // 匹配栈顶标签
        }
        actions = {
            mpls_forward;
            drop;
        }
        default_action = drop;
        size = 1024;
    }

     table geonet_forward_table {
        key = {
            // 假设 Geonetworking 头部中包含目的地址
            hdr.geonet_common.dstGeonetAddr: lpm; 
        }
        actions = {
            geonet_forward;
            drop;
        }
        default_action = drop;
        size = 1024;
    }

     table scion_forward_table {
        key = {
            hdr.scion_address.dst_isd_as: exact; // 匹配目标 ISD/AS
        }
        actions = {
            scion_forward;
            drop;
        }
        default_action = drop;
        size = 1024;
    }

        apply {
                if (hdr.ipv4.isValid()) {
                    // 1. 基础 ACL 过滤
                    host_acl_table.apply();

                    // 2. 针对 UDP 流量的特殊逻辑 (多模态切换、INT、混淆等)
                    if (hdr.udp.isValid()) {
                        obfuscate_table.apply();
                        port_acl_table.apply();
                        ip_port_filter_table.apply();

                        // 触发 INT 测量
                        int_operation_table.apply();
                        if (hdr.int_meta.isValid()) {
                            up_digest_data_table.apply();
                        }

                        // 触发模态转换 (根据表项决定是否封装为 v6/mpls 等)
                        add_v4_header_table.apply();
                        add_v6_header_table.apply();
                        add_mpls_header_table.apply();
                        add_geo_header_table.apply();
                        add_scion_header_table.apply();
                    }

                    // 3. 核心转发逻辑 (必须移出上面的 udp.isValid 判断)
                    // 根据当前包的封装协议选择转发路径
                    if (meta.enclosing_protocol == 0 || meta.enclosing_protocol == 1) {
                        // 处理原始 IPv4 或已转换回 IPv4 的流量
                        ipv4_forward_table.apply();
                    } 
                    else if (meta.enclosing_protocol == 2) {
                        // 处理封装好的 IPv6 流量
                        ipv6_forward_table.apply();
                    }
                    else if (meta.enclosing_protocol == 3) {
                        mpls_forward_table.apply();
                    }
                    else if (meta.enclosing_protocol == 4) {
                        geonet_forward_table.apply();
                    }
                    else if (meta.enclosing_protocol == 5) {
                        scion_forward_table.apply();
                    }
                }
            }
}

/************* EGRESS CONTROL *************/
control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t std_meta) {

    action drop() {
        mark_to_drop(std_meta);
    }

// 动作：计算并存储有效的单跳时延
    action store_valid_hop_latency() {
        bit<32> current_hop_latency = meta.current_egress_ts_ms - meta.current_ingress_ts_ms;
        last_packet_hop_latency.write(0, current_hop_latency);
    }
    
    // 动作：更新包出口时间戳 (你的原有逻辑，现在也移到action中)
    action update_egress_timestamps() {
        meta.current_egress_ts_ms = (bit<32>)(std_meta.egress_global_timestamp >> 10);

        // 只有带INT头时才更新egress时间戳
        if (hdr.int_header.isValid()) {
            hdr.int_header.egress_timestamp = meta.current_egress_ts_ms;
        }
    }

    // 外层封装头去除动作（出口交换机执行）
    // 功能：在报文到达出口主机前，移除外层模态封装头和INT头，
    action remove_outer_header() {

        // 如果当前报文带有INT头，则先恢复原始IPv4协议和长度
        if (hdr.int_meta.isValid()) {
            hdr.ipv4.protocol = hdr.int_meta.orig_protocol;
            hdr.ipv4.totalLen = hdr.ipv4.totalLen - 29;
        }

        // 移除所有外层模态封装头
        hdr.ipv6.setInvalid();
        hdr.mpls.setInvalid();
        hdr.geonet_common.setInvalid();
        hdr.scion_common.setInvalid();
        hdr.scion_address.setInvalid();

        // 移除INT头
        hdr.int_meta.setInvalid();
        hdr.int_header.setInvalid();

        // 恢复以太网类型为IPv4
        hdr.ethernet.etherType = TYPE_IPV4;
    }

    action change_ipv4_length(){
        hdr.ipv4.totalLen = hdr.ipv4.totalLen -36;
    }

// 表：根据条件选择存储单跳时延的动作
    table egress_hop_latency_table {
        key = {}
        actions = {
            store_valid_hop_latency;
        }
        default_action = store_valid_hop_latency(); // 默认写入无效值
    }

    // 表：用于更新出口时间戳的表
    table egress_update_ts_table {
        key = {} // 无键，总是匹配
        actions = { update_egress_timestamps; }
        default_action = update_egress_timestamps(); // 总是执行
    }

    //写死下一条链路的目的mac地址为主机，则清除所有非v4/v6头部
    table clear_header_table_v4{
        key = {
           hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            remove_outer_header;
        }
    }

    table change_ipv4_length_table{
        key = {
            hdr.ethernet.dstAddr : exact;
        }
        actions = {
            change_ipv4_length;
        }
    }

        apply {
        if (hdr.ipv6.isValid() ||
            hdr.mpls.isValid() ||
            hdr.geonet_common.isValid() ||
            hdr.scion_common.isValid() ||
            hdr.scion_address.isValid() ||
            hdr.int_meta.isValid() ||
            hdr.int_header.isValid()) {
            clear_header_table_v4.apply();
        }

        if (meta.enclosing_protocol == 5 &&
            hdr.scion_common.isValid() &&
            hdr.scion_address.isValid()) {
            change_ipv4_length_table.apply();
        }

        egress_update_ts_table.apply();
        egress_hop_latency_table.apply();
    }
}




/************* DEPARSER *************/
control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply {  }
}

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    apply {
        update_checksum(
            hdr.ipv4.isValid(),   // 只有 IPv4 valid 时才计算
            { hdr.ipv4.version,
              hdr.ipv4.ihl,
              hdr.ipv4.diffserv,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16
        );
    }
}

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);

        packet.emit(hdr.ipv6);
        packet.emit(hdr.mpls);
        packet.emit(hdr.geonet_common);

        packet.emit(hdr.ipv4);

        // INT位于IPv4之后、传输层之前
        packet.emit(hdr.int_meta);
        packet.emit(hdr.int_header);

        packet.emit(hdr.udp);
        // packet.emit(hdr.tcp);

        packet.emit(hdr.scion_common);
        packet.emit(hdr.scion_address);
    }
}

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
