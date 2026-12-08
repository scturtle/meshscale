# 测试

在仓库根目录执行以下命令。musl 编译环境见[构建说明](../README.md#构建)。

## 静态链接检查

```sh
cargo build --release --locked
bin=target/x86_64-unknown-linux-musl/release/meshscale
file "$bin"
readelf -lW "$bin"  # 不应有 INTERP 段
readelf -dW "$bin"  # 不应有 NEEDED 条目
```

`static-pie linked` 也是纯静态程序；它可以有动态段，但不依赖 ELF 解释器或共享库。

## 原生 H2 客户端：双向三层互通

```sh
cargo build --locked --bins
./tests/native-client.sh
```

Linux 需要 `/dev/net/tun`、可用的用户/网络命名空间、iproute2、ping、Python 3 和 OpenSSL。脚本通过生产管理脚本的 `init/add/list/remove` 流程生成临时身份，分别用原生 `client.json` 和旧 mihomo H2 配置启动客户端。在两个独立网络命名空间内验证错误公钥被拒绝、IPv4/IPv6 双向 ping，以及普通 TCP 监听服务无需端口转发即可访问。不会使用线上身份或修改宿主机路由。可用 `BINS` 指向 release 二进制目录。

## 单元测试

```sh
cargo test --locked
```

## 本地代理 demo 与客户端互测

`python3 examples/generate.py demo` 只用于本机演示：会在新目录生成 30 天自签证书、服务端与两个独立客户端身份。不要用它初始化生产目录。运行 `sudo target/x86_64-unknown-linux-musl/debug/meshscale demo/server.json`，另开终端用 `sing-box run -c demo/sing-box.json`（1081）或 `mihomo -d "$PWD/demo" -f "$PWD/demo/mihomo-h2.yaml"`（1082）。`mihomo.yaml` 为 H3，`mihomo-l4.yaml` 为仅限 TCP 白名单的 L4 模式（1083）。

在支持用户和网络命名空间的 x86_64 Linux 上运行，需要 `/dev/net/tun`、`ip`、`iptables`、`curl`、Python 3 和 OpenSSL。已验证客户端：sing-box v1.15.0-alpha.17、mihomo v1.19.34。

```sh
cargo build --locked
SING_BOX=/absolute/path/to/sing-box MIHOMO=/absolute/path/to/mihomo \
  unshare -Urn bash tests/interop.sh
```

脚本在隔离网络内生成临时凭据，检查 H3/H2 认证、TCP/UDP 转发、H2 回退及 L4 目标白名单。默认使用 musl debug 程序；可设置 `SERVER` 为其他构建产物的绝对路径，例如 `"$PWD/target/x86_64-unknown-linux-musl/release/meshscale"`。
