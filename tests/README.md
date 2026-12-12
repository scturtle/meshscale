# 测试

从仓库根目录运行。单元测试用 `cargo test --locked`；端到端测试先运行 `cargo build --locked --bins`。

| 入口 | 验证内容 |
|---|---|
| `./tests/native-client.sh` | `clients.py` 生成与撤销身份、服务端公钥校验、双向 IPv4/IPv6 ping 与 TCP 连通性、H2 重复登录保护与断网重连 |
| `./tests/interop.sh` | sing-box / mihomo 的 H3、H2 认证与回退、TCP/UDP 转发，以及 L4 目标白名单 |

两个脚本自行创建隔离的 Linux 网络命名空间和临时凭据；`helpers/` 中的 Python 脚本由它们调用。需要 `/dev/net/tun`、用户/网络命名空间、iproute2、ping、Python 3 和 OpenSSL。互操作测试还需要 iptables、curl 和两个代理客户端，可显式指定路径：

```sh
SING_BOX=/absolute/path/to/sing-box MIHOMO=/absolute/path/to/mihomo ./tests/interop.sh
```

**标准 H2 CONNECT-IP**：默认原生测试使用私钥认证。下面两种方式改为用户名/密码认证，额外检查错误密码被拒绝、地址分配和双栈互通。第二条命令由脚本在隔离环境启动 sing-box 服务端，不需要 mihomo；可叠加下文的 `BINS` 和 `BENCH_DELAY_MS`。

```sh
CONNECT_IP=1 ./tests/native-client.sh
SING_BOX_SERVER=/absolute/path/to/sing-box ./tests/native-client.sh
```

使用 meshscale 服务端和 H2 时，原生测试最后会断开 node1 的外层链路并等待 50 秒（空闲 30 秒、等待 PING 应答 15 秒，另留 5 秒余量）。旧链路始终不恢复，确保两端不能靠对方的 TCP 关闭通知清理会话。测试检查旧客户端以失败状态退出，再从 node3 用同一身份重连并 ping 一直空闲的 node2。断网前，同样的登录必须返回 409。此项还需要 `timeout`（GNU coreutils）。

默认测试 `target/debug/` 的产物。原生测试可用 `BINS` 指定二进制目录，互操作测试可用 `SERVER` 指定服务端绝对路径。已验证的代理版本为 sing-box v1.15.0-alpha.17、mihomo v1.19.34。

**可选 H2/H3 吞吐对照**：`BENCH_DELAY_MS` 未设置时不测速。设置后，在同一套原生客户端命名空间中用 `iperf3` 单流正向、反向各传 10 秒。该值是 node1 到服务端外层链路的**单向附加延迟**；`25` 对应约 50 ms 额外 RTT，`0` 不加延迟。需要 `iperf3` 和 iproute2 的 `ss`、`tc`；非零延迟另需内核支持 `netem`。比较不同构建时请使用 release 产物，每组重复多次。

默认使用 H2；`NATIVE_NETWORK=h3` 使用私钥认证的 H3，检查满 MTU 的 IPv6 数据报，不与 `CONNECT_IP=1` 或 `SING_BOX_SERVER` 组合。`BENCH_TARGET=peer`（默认）测到另一节点，`BENCH_TARGET=hub` 测到 meshscale 服务端 TUN。两个方向均报告 iperf3 的发送端与接收端统计。

```sh
cargo build --release --locked --bins
BINS="$PWD/target/release" BENCH_DELAY_MS=0 ./tests/native-client.sh
BINS="$PWD/target/release" BENCH_DELAY_MS=25 ./tests/native-client.sh
```

**手动 demo**：`python3 scripts/generate.py demo` 生成临时自签配置，用 `sudo target/debug/meshscale demo/server.json` 启动服务端，另开终端运行 `sing-box run -c demo/sing-box.json` 或 `mihomo -d "$PWD/demo" -f "$PWD/demo/mihomo.yaml"`。不要将 demo 凭据用于生产。

**部署前检查**：在目标机器上分别运行 `ldd target/release/meshscale` 和 `ldd target/release/meshscale-client`，确认没有缺失的动态库。
