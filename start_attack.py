from p4utils.mininetlib.network_API import NetworkAPI

net = NetworkAPI()

# 设置日志级别和P4源文件
net.setLogLevel('info')
net.setCompiler(p4rt=False)  # 使用P4Runtime

net.addP4Switch('s3',cli_input='s3-commands-attack.txt')
# net.addP4Switch('s3')
net.setP4Source('s3','new_topo.p4')
net.mixed()

# 设置最大带宽为10Mbps
net.setBwAll(10)



# 启用调试和数据包捕获
net.enablePcapDumpAll()
net.enableLogAll()
net.enableCli()
# 启动网络
net.startNetwork()
