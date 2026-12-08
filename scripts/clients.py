#!/usr/bin/env python3
"""管理当前目录（脚本所在目录）的 meshscale 服务端和客户端配置。"""
import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
SERVER = ROOT / 'server.json'
CLIENTS = ROOT / 'clients'
ENDPOINT = ROOT / 'endpoint.json'  # 公网入口，不写入服务端协议配置
DEFAULT_ENDPOINT = {'host': None, 'port': 443}  # 不猜测公网域名；init 时由管理员指定
CERT = '/etc/cert/cert.pem'  # 已部署的叶子证书；只读公钥，不需要服务端私钥


def read(path):
    return json.loads(path.read_text())


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n')


def openssl(*args, data=None):
    return subprocess.check_output(['openssl', *args], input=data, stderr=subprocess.DEVNULL)


def b64(data):
    return base64.b64encode(data).decode()


def identity(auth):
    return (auth['type'], auth.get('username') if auth['type'] == 'basic' else auth['public_key'])


def client_identity(folder):
    """从客户端配置识别 peer，不另存一份容易失步的名单。"""
    if (folder / 'sing-box.json').exists():
        return 'basic', read(folder / 'sing-box.json')['endpoints'][0]['username']
    if (folder / 'client.json').exists():
        peer = read(folder / 'client.json')['peer']
    else:
        peer = read(folder / 'mihomo.yaml')['proxies'][0]
    private = base64.b64decode(peer['private-key'], validate=True)
    public = openssl('pkey', '-inform', 'DER', '-pubout', '-outform', 'DER', data=private)
    return 'spki', b64(public)


def free_addresses(server):
    used = {ipaddress.ip_address(a) for p in server['peers'] for a in p['addresses']}
    interfaces = [ipaddress.ip_interface(a) for a in server['tun']['addresses']]
    used.update(i.ip for i in interfaces)
    addresses = []
    for iface in interfaces:
        addr = next((a for a in iface.network.hosts() if a not in used), None)
        if addr is None:
            raise ValueError(f'{iface.network} 没有空闲地址')
        addresses.append(str(addr))
    return addresses


def generate(folder, server, args):
    addresses = free_addresses(server)
    port = args.port  # 公网 nginx 入口；与 meshscale 自身的监听端口无关
    pem = openssl('x509', '-in', CERT, '-pubkey', '-noout')
    public = openssl('pkey', '-pubin', '-outform', 'DER', data=pem)
    if args.kind == 'sing-box':
        auth = {'type': 'basic', 'username': args.name, 'password': secrets.token_urlsafe(32)}
        ep = {'type': 'masque-client', 'tag': 'mesh', 'server': args.host, 'server_port': port,
              'version': 2, 'disable_version_fallback': True, 'username': args.name, 'password': auth['password'],
              'tls': {'enabled': True, 'server_name': args.host,
                      'certificate_public_key_sha256': [b64(hashlib.sha256(public).digest())]}}
        write(folder / 'sing-box.json', {
            'inbounds': [{'type': 'mixed', 'listen': '127.0.0.1', 'listen_port': args.local_port or 1081}],
            'endpoints': [ep], 'route': {'final': 'mesh', 'rules': [{'inbound': 'mesh', 'action': 'reject'}]}})
    else:
        key = openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout')
        auth = {'type': 'spki', 'public_key': b64(openssl('pkey', '-pubout', '-outform', 'DER', data=key))}
        proxy = {'server': args.host, 'port': port, 'sni': args.host,
                 'public-key': b64(public), 'private-key': b64(openssl('ec', '-outform', 'DER', data=key))}
        for address in addresses:
            ip = ipaddress.ip_address(address)
            proxy['ip' if ip.version == 4 else 'ipv6'] = f'{ip}/{ip.max_prefixlen}'
        if args.kind == 'native':
            networks = [ipaddress.ip_interface(a).network for a in server['tun']['addresses']]
            if not any(n.version == 4 for n in networks):
                raise ValueError('原生客户端需要 IPv4 隧道地址')
            tun = {f'ipv{n.version}-network': str(n) for n in networks}
            write(folder / 'client.json', {'peer': proxy, 'meshscale-tun': tun})
        else:
            proxy.update(name='mesh', type='masque', network='h2', mtu=1280, udp=True)
            config = {'mixed-port': args.local_port or 1082, 'mode': 'rule', 'ipv6': True,
                      'proxies': [proxy], 'rules': ['MATCH,mesh']}
            write(folder / 'mihomo.yaml', config)  # JSON 也是合法的 YAML
            write(folder / 'mihomo-h2.yaml', config)  # 保留原有的 H2 文件名
    return {'addresses': addresses, 'auth': auth}


def restart():
    subprocess.run(['sudo', '-n', 'systemctl', 'restart', 'meshscale.service'], check=True)
    time.sleep(1)  # Type=simple，留出启动和绑定端口的时间
    subprocess.run(['systemctl', 'is-active', '--quiet', 'meshscale.service'], check=True)


def check_name(name):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', name):
        raise ValueError('名称仅限 1–64 个字母、数字、下划线或短横线，且须以字母或数字开头')


def initialize(args):
    """先离线创建一个真实 peer，首次启动时无需临时账号或虚构公钥。"""
    check_name(args.name)
    if any(p.exists() for p in (SERVER, CLIENTS, ENDPOINT)):
        raise ValueError('已有配置；不会覆盖，请用 list/add 管理现有设备')
    cred = '/run/credentials/meshscale.service'
    server = {'listen': '127.0.0.1:4443', 'certificate': f'{cred}/cert.pem', 'private_key': f'{cred}/key.pem',
              'tun': {'name': 'mesh0', 'addresses': ['10.77.0.1/24', 'fd77::1/64'], 'routes': []}, 'peers': []}
    with tempfile.TemporaryDirectory(dir=ROOT, prefix='.init-') as tmp:
        staged = Path(tmp)
        folder = staged / 'clients' / args.name
        folder.mkdir(parents=True)
        server['peers'].append(generate(folder, server, args))
        write(staged / 'server.json', server)
        write(staged / 'endpoint.json', {'host': args.host, 'port': args.port})
        for name in ('clients', 'endpoint.json', 'server.json'):
            (staged / name).rename(ROOT / name)
    print(f'已初始化：{SERVER}，首台设备 {CLIENTS / args.name}。尚未启动服务。')


def manage(args):
    if args.command == 'init':
        return initialize(args)
    server = read(SERVER)
    peers = {identity(p['auth']): p for p in server['peers']}
    if args.command == 'list':
        for folder in sorted(CLIENTS.iterdir()):
            peer = peers[client_identity(folder)]
            kind = 'native' if (folder / 'client.json').exists() else ('sing-box' if peer['auth']['type'] == 'basic' else 'mihomo')
            print(f"{folder.name:20} {kind:9} {', '.join(peer['addresses'])}")
        return

    check_name(args.name)
    folder = CLIENTS / args.name
    with tempfile.TemporaryDirectory(dir=ROOT, prefix='.change-') as tmp:
        work = Path(tmp)
        staged = work / 'client'
        if args.command == 'add':
            if folder.exists():
                raise ValueError('同名客户端已存在')
            staged.mkdir()
            peer = generate(staged, server, args)
            if identity(peer['auth']) in peers:
                raise ValueError('服务端已有此身份，请更换名称')
            server['peers'].append(peer)
        else:
            if not folder.is_dir():
                raise ValueError('客户端不存在')
            peer = peers[client_identity(folder)]
            if len(peers) == 1:
                raise ValueError('服务端至少需要一个 peer，请先添加替代客户端')
            server['peers'].remove(peer)

        # 服务接受新配置以后才发布/删除客户端文件。失败则恢复原配置并重新启动。
        write(work / 'new.json', server)
        os.link(SERVER, work / 'previous.json')
        (work / 'new.json').replace(SERVER)
        try:
            restart()
            if args.command == 'add':
                staged.rename(folder)
            else:
                folder.rename(staged)
        except (Exception, KeyboardInterrupt):
            (work / 'previous.json').replace(SERVER)
            restart()
            raise
    if args.command == 'add':
        print(f'已添加：{folder}（{", ".join(peer["addresses"])}）')
    else:
        print(f'已删除并撤销：{args.name}')


def main():
    parser = argparse.ArgumentParser(description='管理 meshscale 客户端；增删会短暂中断现有连接。')
    cmds = parser.add_subparsers(dest='command', required=True)
    cmds.add_parser('list', help='列出名称、类型和隧道 IP')
    add = cmds.add_parser('add', help='创建独立身份、分配 IP 并生成客户端配置')
    init = cmds.add_parser('init', help='首次部署：离线生成服务端配置和首台原生设备')
    init.set_defaults(kind='native')
    for cmd in (init, add):
        cmd.add_argument('name', metavar='NAME')
        cmd.add_argument('--host', help='公网 H2 域名（默认读取 endpoint.json）')
        cmd.add_argument('--port', type=int, help='公网 H2 端口（默认读取 endpoint.json）')
    add.add_argument('kind', nargs='?', default='native', choices=['native', 'sing-box', 'mihomo'])
    add.add_argument('--local-port', type=int, help='本机代理端口（默认 sing-box 1081、mihomo 1082）')
    cmds.add_parser('remove', help='撤销身份并删除对应客户端文件').add_argument('name', metavar='NAME')
    args = parser.parse_args()
    if args.command in ('init', 'add'):
        endpoint = read(ENDPOINT) if ENDPOINT.exists() else DEFAULT_ENDPOINT
        args.host = args.host if args.host is not None else endpoint['host']
        args.port = args.port if args.port is not None else endpoint['port']
        if not args.host:
            parser.error('请用 --host 指定公网域名（init 会将其保存到 endpoint.json）')
        if not 1 <= args.port <= 65535:
            parser.error('--port 必须在 1–65535 之间')
    if args.command == 'add' and args.kind == 'native' and args.local_port is not None:
        parser.error('原生客户端不监听代理端口')
    if args.command == 'add' and args.local_port is not None and not 1 <= args.local_port <= 65535:
        parser.error('--local-port 必须在 1–65535 之间')
    os.umask(0o077)
    with (ROOT / '.clients.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        manage(args)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f'操作失败：{exc}')
