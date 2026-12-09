# 部署：一个公网入口，两台 Linux 节点

以下区分三种角色：**构建机**编译两个程序；**公网服务端**运行 nginx 和 `meshscale`；**节点**运行 `meshscale-client`。`mesh.example.org`、`node-a`、`node-b` 都是占位示例。已在运行的部署不要重新 `init`；见[已有配置](#已有配置)。

## 1. 服务端

前提：域名解析到公网主机，`443/TCP` 可达，nginx 支持 `stream_ssl_preread`。服务端和节点需要 Linux `/dev/net/tun`、支持 `LoadCredential` 的 systemd。先确认示例 mesh 网段与 LAN、容器和其他 VPN 不冲突。

把**服务端二进制**、`scripts/clients.py` 和 `deploy/` 复制到服务端的临时安装目录。以下命令在这个目录执行。模板使用 `/srv/meshscale`；如需放在管理员的 `~/meshscale`，将下面的 `DATA` 改为 `"$HOME/meshscale"`。目录归部署管理员，不是服务的运行用户。

```sh
DATA=/srv/meshscale
sudo install -d -m 700 -o "$(id -un)" -g "$(id -gn)" "$DATA"
install -m 700 scripts/clients.py "$DATA/clients.py"
sudo install -m 755 meshscale /usr/local/bin/meshscale
```

准备域名对应的 **ECDSA 叶子证书** `/etc/cert/cert.pem`（例如 P-384）及私钥 `/etc/cert/key.pem`。不要把服务器私钥交给客户端，也不必把它改成所有用户可读。Python 3 和 OpenSSL 用于生成设备配置；管理员能读取叶子证书即可。

```sh
"$DATA/clients.py" init node-a --host mesh.example.org
sed "s|/srv/meshscale/server.json|$DATA/server.json|" deploy/systemd/meshscale.service \
  | sudo tee /etc/systemd/system/meshscale.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now meshscale.service
```

`init` 不调用 systemd，不覆盖已有配置。它创建：

```text
$DATA/
├── server.json                 # 127.0.0.1:4443、mesh0、已授权 peers
├── endpoint.json               # 分发给客户端的公网域名和端口，默认端口 443
├── clients.py
└── clients/node-a/client.json  # 含 node-a 私钥，0600
```

`server.json` 中的证书和私钥路径位于 `/run/credentials/meshscale.service/`：systemd 启动时从 `/etc/cert/` 创建只读副本，让低权限进程不必直接读原私钥。**不要编辑 `/run` 下的文件**。如改用其他证书目录，需要同步修改服务单元中的 `LoadCredential` 和 `clients.py` 的 `CERT`（叶子证书路径）。

## 2. nginx：按 SNI 透传 TCP

这个入口**不能用 HTTP `location` 或终止 TLS 的反代代替**：meshscale 要与节点直接完成 TLS 客户端认证。若 nginx **已经**用 `stream` 和 `ssl_preread` 监听 `443/TCP`，只在现有的 `map $ssl_preread_server_name ...` 中增加下面一行（[片段](nginx/meshscale.map)），保留原来的站点和默认分支：

```nginx
mesh.example.org 127.0.0.1:4443;
```

若 **443 目前空闲且只提供 mesh 服务**，不需要 map，在 nginx 顶层已有或新建的 `stream { ... }` 里放 `server { listen 443; proxy_pass 127.0.0.1:4443; }` 即可。若现状是 `http` 直接占用 `443`，不要再添加第二个 `listen 443`；共用端口前需先规划将原 HTTPS 站点迁到内网监听，由 `stream` 统一分流。

```sh
sudo nginx -t && sudo systemctl reload nginx
openssl s_client -connect mesh.example.org:443 -servername mesh.example.org -alpn h2 </dev/null
```

预期能协商 `h2`。原生客户端校验的是配置中固定的叶子公钥；普通 `openssl s_client` 若缺中间证书，信任链结果与此不同。这个部署不需要对公网开放 `4443` 或变更 `443/UDP`。证书续签沿用自己的 ACME 流程，成功安装后 `sudo systemctl try-restart meshscale.service` 以加载新副本。**只续期且公钥不变无需重发配置；若换钥，必须安全更新每个节点的服务端公钥固定值。**

## 3. 添加与安装节点

在**服务端**以部署管理员运行（增删需要能执行 `sudo -n systemctl restart meshscale.service`）：

```sh
"$DATA/clients.py" add node-b      # 默认 native；复用 endpoint.json 的公网入口
"$DATA/clients.py" list
```

每台设备一个身份、一个未占用的隧道地址。新建空环境中 `node-a` 通常是 `.2`、`node-b` 是 `.3`；不要硬编码已有环境的地址。把 `clients/node-a/client.json`、`clients/node-b/client.json` **分别**通过 SSH 等可信通道交给对应节点，用 `0700` 目录、`0600` 文件暂存。只分发该节点自己的文件，不能把整个 `clients/` 当安装包。单独复制客户端二进制和 `deploy/systemd/meshscale-client@.service`。

在**每台节点**的临时安装目录执行，`NODE` 取该节点名。若正用 mihomo 或旧 unit 运行同一身份，先停用该客户端，保留独立管理连接；不要停无关的网络服务。

```sh
NODE=node-a                       # 第二台改为 node-b
sudo install -m 755 meshscale-client /usr/local/bin/meshscale-client
sudo install -d -m 700 /etc/meshscale-client
sudo install -m 600 client.json "/etc/meshscale-client/$NODE.json"
sudo install -m 644 deploy/systemd/meshscale-client@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now "meshscale-client@$NODE.service"
```

认证成功后才创建 `msmesh0`，真实地址与服务端登记一致。`client.json` 的 `peer` 包含公网入口、SNI、双向认证密钥和本机地址；`tun.ipv4`、`tun.ipv6` 指定直连网段，可用 `tun.device` 自定义接口名。未设置 `tun` 时，客户端从 `peer` 地址推导 IPv4 `/24` 和 IPv6 `/64` 网段。两端无需设置 SOCKS、改 DNS、开启系统 IP 转发或做 NAT。反过来，这也意味着 **mesh 内其他已授权节点可以访问本机监听的服务**；用主机防火墙控制 `msmesh0` 上的入站流量。

## 4. 验证与日常维护

以下以 `node-b = 100.112.77.3 / fd7a:115c:a1e0:77::3` 为例，在 `node-a` 执行：

```sh
ip -br addr show msmesh0
ip route get 100.112.77.3             # 应为 dev msmesh0，源地址为 node-a 的 mesh 地址
ip route get 1.1.1.1               # 应仍走原来的出口
ping -c 2 100.112.77.3
ping -6 -c 2 fd7a:115c:a1e0:77::3
ssh user@100.112.77.3                 # 使用对端已有 SSH 用户/密钥，并正常验证主机指纹
```

在 `node-b` 用 `node-a` 的地址反向验证。若连接失败，按顺序检查：

| 现象 | 先查什么 |
|---|---|
| 没有 `msmesh0` | `journalctl -u meshscale-client@node-a -n 30`；域名/SNI、H2、证书固定值、`/dev/net/tun`、是否已有同名接口 |
| `CONNECT returned 409` | 同一身份已经在线；停旧进程，不要复制另一台设备的配置 |
| ping 通但 SSH 不通 | 对端 `ss -lnt` 是否监听 mesh 地址或 `0.0.0.0:22`；防火墙是否允许；不要关闭主机密钥检查 |
| 修改配置未生效 | 改磁盘上的源文件并重启**对应的**服务，`LoadCredential` 不会热更新 |

撤销设备：先停用该设备的客户端 unit，再在服务端执行 `"$DATA/clients.py" remove node-b`。增删会重启服务端，现有隧道短暂断开，模板中的 `Restart=on-failure` 会重新连接。脚本不能删除最后一个 peer；可先添加替代设备。`list` 不重启。

### 已有配置

- 不要重新 `init` 或因更新管理脚本而重发凭据。原生客户端只读取原生 JSON 配置；若从现有 mihomo 节点切换，把入口、密钥和节点地址填入 `peer`，在 `tun` 指定本机 mesh 网段即可沿用原身份。`list` 的类型表示**磁盘上的配置格式**，不代表正在运行的程序。
- 老安装若没有 `endpoint.json`，新增设备时显式传 `--host`，或在 `server.json` 旁放 `{"host":"mesh.example.org","port":443}`。已有客户端不会被改写。已有正常运行的 unit 不需要改名或替换。
- 只需代理时，可用 `add NAME sing-box` 或 `add NAME mihomo`；这两种应用配置不要与原生系统 TUN 的双向入站能力混淆。H3 或本地自签 demo 见[测试说明](../tests/README.md)。
