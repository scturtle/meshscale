# meshscale

meshscale 是一套用 Rust 编写的自托管组网服务端和客户端，用途类似 Cloudflare Mesh 和 Tailscale：让多台 Linux 设备通过私有 IPv4/IPv6 地址互访。每台设备主动连接公网服务端，由服务端转发节点间的流量，无需为每台设备开放公网 SSH 端口。

## 构建

在 Linux 上准备 Rust stable、CMake、C/C++ 编译器和 Clang/libclang，然后运行：

```sh
cargo build --release --locked --bins
```

`target/release/` 下会生成服务端 `meshscale` 和客户端 `meshscale-client`。

## 使用

在服务端用 `clients.py add` 为每台设备生成独立的 `client.json`，通过安全通道交给对应设备。在节点的配置目录运行 `sudo meshscale-client` 即可连接。用服务端的 `clients.py list` 查看已配置的节点，`sudo meshscale peers` 查看当前会话，再用 `ping` 或 `ssh` 访问对端。原生客户端默认通过 `dig` 检测动态入口，见[部署指南](deploy/README.md)。

## 部署

[部署指南](deploy/README.md)：首次初始化、配置 nginx 入口、用 systemd 启动服务端和节点。验证连通性或运行本地 demo 见[测试说明](tests/README.md)。
