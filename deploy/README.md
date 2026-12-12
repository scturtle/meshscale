# 部署

准备好[编译产物](../README.md#构建)和 `deploy/`；服务端另需 `scripts/clients.py`、Python 3 和 OpenSSL。两端均需 Linux、`/dev/net/tun` 和支持 `LoadCredential` 的 systemd。下文域名和节点名请替换为实际值。

## 1. 服务端

将域名指向公网服务器，准备 ECDSA 证书 `/etc/cert/cert.pem` 和私钥 `/etc/cert/key.pem`。**仅首次部署**执行：

```sh
sudo install -m 755 meshscale /usr/local/bin/
sudo install -d -m 700 -o "$(id -un)" -g "$(id -gn)" /srv/meshscale
install -m 700 scripts/clients.py /srv/meshscale/
/srv/meshscale/clients.py init
/srv/meshscale/clients.py add node-a --host mesh.example.org:443
sudo install -m 644 deploy/systemd/meshscale.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now meshscale.service
```

## 2. nginx 入口

将公网 `443/TCP` **透传**到 `127.0.0.1:4443`，不要终止 TLS。共用 443 时，在现有 nginx `stream` 的 SNI `map` 中加入 `mesh.example.org 127.0.0.1:4443;`；若 443 空闲且专供 mesh，在 `stream` 中加入 `server { listen 443; proxy_pass 127.0.0.1:4443; }`。执行 `sudo nginx -t && sudo systemctl reload nginx`。

## 3. 添加与安装节点

在服务端运行 `/srv/meshscale/clients.py add node-b` 即可添加第二台，自动沿用首台的入口。通过 SSH 等安全通道将 `/srv/meshscale/clients/<节点名>/client.json` **只交给对应节点**（含私钥）。在各节点执行：

```sh
NODE=node-a  # 第二台改为 node-b
sudo install -m 755 meshscale-client /usr/local/bin/
sudo install -d -m 700 /etc/meshscale-client
sudo install -m 600 client.json "/etc/meshscale-client/$NODE.json"
sudo install -m 644 deploy/systemd/meshscale-client@.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now "meshscale-client@$NODE.service"
```

### 可选：原生客户端连接 sing-box 的 H2 CONNECT-IP 服务端

`clients.py` 生成的私钥配置继续使用原有模式。要连接 sing-box 的 `masque-server`（启用 TLS、HTTP/2 和用户认证），改用下面的 `client.json`，不要再填 `private-key`、`ip` 或 `ipv6`：

```json
{
  "peer": {
    "server": "mesh.example.org", "port": 443, "sni": "mesh.example.org",
    "public-key": "替换为服务端证书的 Base64 SPKI",
    "username": "node-a", "password": "替换为该用户的密码"
  },
  "tun": {"ipv4": "100.112.77.0/24", "ipv6": "fd7a:115c:a1e0:77::/64"}
}
```

从可信的服务端证书提取公钥（不是证书指纹），通过安全渠道分发：

```sh
openssl x509 -in /etc/cert/cert.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl base64 -A
```

客户端使用标准路径 `/.well-known/masque/ip/*/*/` 和 HTTP Basic，等待服务端下发一个 IPv4 /32 和可选的 IPv6 /128。地址必须属于本地 `tun` 指定的网段（默认值如上）；不会安装服务端通告的其他路由。重连时地址可能变化。此模式也可用于配置了 `basic` 身份的 meshscale 服务端。

### 可选：mihomo 经服务器访问 IPv4 公网

在 `/srv/meshscale/server.json` 的 `tun.routes` 中加入 `"0.0.0.0/0"`，然后在服务端执行（替换为实际 mesh 网段和出口网卡）：

```sh
MESH_NET=100.112.77.0/24
WAN=ens5
sudo systemctl restart meshscale.service
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -C POSTROUTING -s "$MESH_NET" -o "$WAN" -j MASQUERADE 2>/dev/null ||
  sudo iptables -t nat -A POSTROUTING -s "$MESH_NET" -o "$WAN" -j MASQUERADE
```

防火墙需允许转发及回包，并限制不应访问的内网。用 mihomo 经 mesh 访问 `https://1.1.1.1/cdn-cgi/trace`，确认 `ip=` 为服务器出口 IP 后，持久化 sysctl 和防火墙规则。

## 4. 验证与日常维护

服务端用 `/srv/meshscale/clients.py list` 查看地址，从一台节点 `ping` 另一台的 mesh 地址。撤销设备用 `/srv/meshscale/clients.py remove node-b`。运行中的服务增删设备时会短暂断线，管理员需能执行 `sudo -n systemctl restart meshscale.service`。
