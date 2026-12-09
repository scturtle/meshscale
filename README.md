# meshscale

用 Rust 把多台 Linux 设备接入同一个私有 IPv4/IPv6 网络。每台设备只需主动连接公网服务端，不必开放自己的公网 SSH 端口。使用原生客户端后，mesh 地址就在系统网卡上；`ping`、`ssh` 和已有监听服务都能直接使用，不需要 SOCKS 或逐端口转发。

```text
node-a  msmesh0 (.2) ── TLS/H2 ──┐
                                ├── mesh.example.org:443/TCP ── nginx SNI 透传 ── meshscale:4443
node-b  msmesh0 (.3) ── TLS/H2 ──┘                                            mesh0 (.1)
```

这里的域名和节点名均为示例。默认网络是 `100.112.77.0/24`、`fd7a:115c:a1e0:77::/64`；客户端只添加这两个网段的直连路由，不接管 DNS 或默认路由。它们位于 Tailscale 使用的地址范围内，和真实 Tailscale 或其他 VPN 共存时请先排查路由冲突。公网 `443/UDP` 可以继续给其他服务使用。

## 构建

在 glibc Linux 上，使用宿主机的 Rust target 构建（x86_64 上通常是 `x86_64-unknown-linux-gnu`）：

```sh
cargo build --release --locked --bins
```

构建机需要 Rust stable、CMake、C/C++ 编译器和 Clang/libclang。默认产物在 `target/release/`：公网主机安装 `meshscale`，节点安装 `meshscale-client`。两者动态链接系统库；跨发行版部署时，建议在目标机器或兼容的较旧发行版上构建，并在目标机运行 `ldd` 检查依赖。

## 使用

1. **[搭建服务端与 nginx 入口](deploy/README.md#1-服务端)**：用自己的 ECDSA 证书，运行 `clients.py init node-a --host mesh.example.org` 初始化首台设备。
2. **[添加并安装节点](deploy/README.md#3-添加与安装节点)**：`clients.py add node-b` 生成独立身份，把该设备的 `client.json` 交给它，用 systemd 启动。
3. **[验证双向互通](deploy/README.md#4-验证与日常维护)**：在一端 `ping` 或 `ssh` 另一端的 mesh 地址。以 `clients.py list` 显示的地址为准。

| 路径 | 用途 |
|---|---|
| `src/main.rs`、`src/router.rs` | 服务端入口、设备身份与 IP 包转发 |
| `src/bin/meshscale-client/` | 原生客户端：配置读取、H2 公钥认证、系统 TUN |
| `scripts/clients.py` | 服务端初始化、分配地址、生成配置、撤销设备 |
| `deploy/` | 生产部署步骤、systemd 单元、nginx 分流片段 |
| `examples/generate.py` | **仅限本地 demo**：生成短期自签证书及 sing-box/mihomo 互操作配置 |

服务端也支持 sing-box、mihomo、H3 和受白名单限制的 `h3-l4proxy`。这些是代理客户端或可选入口，不是节点双向 SSH 的前提。原生客户端使用包含 `peer` 和可选 `tun` 的 `client.json`。

[构建检查、单元测试与隔离网络互测](tests/README.md)
