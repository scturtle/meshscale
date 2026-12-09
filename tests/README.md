# 测试

从仓库根目录运行。单元测试用 `cargo test --locked`；端到端测试先运行 `cargo build --locked --bins`。

| 入口 | 验证内容 |
|---|---|
| `./tests/native-client.sh` | `clients.py` 生成与撤销身份、服务端公钥校验、两个原生节点间双向 IPv4/IPv6 ping 与 TCP 连通性 |
| `./tests/interop.sh` | sing-box / mihomo 的 H3、H2 认证与回退、TCP/UDP 转发，以及 L4 目标白名单 |

两个脚本自行创建隔离的 Linux 网络命名空间和临时凭据；`helpers/` 中的 Python 脚本由它们调用。需要 `/dev/net/tun`、用户/网络命名空间、iproute2、ping、Python 3 和 OpenSSL。互操作测试还需要 iptables、curl 和两个代理客户端，可显式指定路径：

```sh
SING_BOX=/absolute/path/to/sing-box MIHOMO=/absolute/path/to/mihomo ./tests/interop.sh
```

默认测试 `target/debug/` 的产物。原生测试可用 `BINS` 指定二进制目录，互操作测试可用 `SERVER` 指定服务端绝对路径。已验证的代理版本为 sing-box v1.15.0-alpha.17、mihomo v1.19.34。

**手动 demo**：`python3 scripts/generate.py demo` 生成临时自签配置，用 `sudo target/debug/meshscale demo/server.json` 启动服务端，另开终端运行 `sing-box run -c demo/sing-box.json` 或 `mihomo -d "$PWD/demo" -f "$PWD/demo/mihomo.yaml"`。不要将 demo 凭据用于生产。

**部署前检查**：在目标机器上分别运行 `ldd target/release/meshscale` 和 `ldd target/release/meshscale-client`，确认没有缺失的动态库。
