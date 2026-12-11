#!/usr/bin/env python3
"""管理当前目录（脚本所在目录）的 meshscale 服务端和客户端配置。"""
import argparse
import base64
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
SERVER = ROOT / 'server.json'
CLIENTS = ROOT / 'clients'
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


def client_profile(folder):
    return read(folder / 'client.json')['peer']


def client_folders():
    return sorted(p.parent for p in CLIENTS.glob('*/client.json') if p.is_file())


def resolve_endpoint(value):
    if value is None:
        folders = client_folders()
        if not folders:
            raise ValueError('首台设备需要用 --host 指定公网入口')
        peer = client_profile(folders[0])
        return peer['server'], peer['port'], peer.get('sni', peer['server'])

    match = re.fullmatch(r'(?:\[([^\]]+)\]|([a-zA-Z0-9._-]+))(?::([0-9]+))?', value)
    if not match:
        raise ValueError('--host 格式为域名[:端口] 或 [IPv6地址][:端口]')
    ipv6, host, port = match.groups()
    if ipv6:
        host = str(ipaddress.IPv6Address(ipv6))
    port = int(port) if port is not None else 443
    if not 1 <= port <= 65535:
        raise ValueError('公网端口必须在 1–65535 之间')
    return host, port, host


def client_identity(folder):
    peer = client_profile(folder)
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


def generate(folder, server, endpoint):
    addresses = free_addresses(server)
    host, port, sni = endpoint
    pem = openssl('x509', '-in', CERT, '-pubkey', '-noout')
    public = openssl('pkey', '-pubin', '-outform', 'DER', data=pem)
    key = openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout')
    auth = {'type': 'spki', 'public_key': b64(openssl('pkey', '-pubout', '-outform', 'DER', data=key))}
    peer = {'server': host, 'port': port, 'sni': sni,
            'public-key': b64(public), 'private-key': b64(openssl('ec', '-outform', 'DER', data=key))}
    for address in addresses:
        ip = ipaddress.ip_address(address)
        peer['ip' if ip.version == 4 else 'ipv6'] = f'{ip}/{ip.max_prefixlen}'
    networks = [ipaddress.ip_interface(a).network for a in server['tun']['addresses']]
    if not any(n.version == 4 for n in networks):
        raise ValueError('原生客户端需要 IPv4 隧道地址')
    tun = {f'ipv{n.version}': str(n) for n in networks}
    write(folder / 'client.json', {'peer': peer, 'tun': tun})
    return {'addresses': addresses, 'auth': auth}


def restart():
    subprocess.run(['sudo', '-n', 'systemctl', 'restart', 'meshscale.service'], check=True)
    time.sleep(1)  # Type=simple，留出启动和绑定端口的时间
    subprocess.run(['systemctl', 'is-active', '--quiet', 'meshscale.service'], check=True)


def check_name(name):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', name):
        raise ValueError('名称仅限 1–64 个字母、数字、下划线或短横线，且须以字母或数字开头')


def initialize():
    if SERVER.exists() or CLIENTS.exists():
        raise ValueError('已有配置；不会覆盖，请用 list/add 管理现有设备')
    cred = '/run/credentials/meshscale.service'
    server = {'listen': '127.0.0.1:4443', 'certificate': f'{cred}/cert.pem', 'private_key': f'{cred}/key.pem',
              'tun': {'name': 'mesh0', 'addresses': ['100.112.77.1/24', 'fd7a:115c:a1e0:77::1/64'], 'routes': []}, 'peers': []}
    with tempfile.TemporaryDirectory(dir=ROOT, prefix='.init-') as tmp:
        staged = Path(tmp) / 'server.json'
        write(staged, server)
        staged.rename(SERVER)
    print(f'已初始化：{SERVER}。首次启动前请用 add NAME --host HOST 添加设备。')


def manage(args):
    if args.command == 'init':
        return initialize()
    server = read(SERVER)
    peers = {identity(p['auth']): p for p in server['peers']}
    if args.command == 'list':
        for folder in client_folders():
            peer = peers[client_identity(folder)]
            print(f"{folder.name:20} {', '.join(peer['addresses'])}")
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
            peer = generate(staged, server, resolve_endpoint(args.host))
            CLIENTS.mkdir(exist_ok=True)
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
        # 首台设备离线配置；空 peers 的服务还不能启动。
        try:
            if peers:
                restart()
            if args.command == 'add':
                staged.rename(folder)
            else:
                folder.rename(staged)
        except (Exception, KeyboardInterrupt):
            (work / 'previous.json').replace(SERVER)
            if peers:
                restart()
            raise
    if args.command == 'add':
        print(f'已添加：{folder}（{", ".join(peer["addresses"])}）')
    else:
        print(f'已删除并撤销：{args.name}')


def main():
    parser = argparse.ArgumentParser(description='管理 meshscale 客户端；增删会短暂中断现有连接。')
    cmds = parser.add_subparsers(dest='command', required=True)
    cmds.add_parser('list', help='列出设备名称和隧道 IP')
    add = cmds.add_parser('add', help='创建独立身份、分配 IP 并生成客户端配置')
    cmds.add_parser('init', help='首次部署：仅生成 server.json')
    add.add_argument('name', metavar='NAME')
    add.add_argument('--host', metavar='HOST[:PORT]', help='公网 mesh 入口（省略端口用 443，不传则沿用已有设备）')
    cmds.add_parser('remove', help='撤销身份并删除对应客户端文件').add_argument('name', metavar='NAME')
    args = parser.parse_args()
    os.umask(0o077)
    with (ROOT / '.clients.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        manage(args)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f'操作失败：{exc}')
