#!/usr/bin/env python3
"""Generate a fresh localhost demo. No third-party Python modules or Cloudflare account."""
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys


def openssl(*args):
    return subprocess.check_output(['openssl', *args])


def b64(data):
    return base64.b64encode(data).decode('ascii')


def save(name, obj):
    Path(name).write_text(json.dumps(obj, indent=2) + '\n')


if len(sys.argv) != 2:
    sys.exit('usage: python3 examples/generate.py NEW_DIRECTORY')
os.umask(0o077)
out = Path(sys.argv[1]).absolute()
out.mkdir()  # Never overwrite existing credentials.
os.chdir(out)
for name in ['server', 'mihomo']:
    openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', name + '.key')
openssl('req', '-new', '-x509', '-days', '30', '-key', 'server.key', '-out', 'server.crt',
        '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1')


def pub(name):
    return b64(openssl('pkey', '-in', name + '.key', '-pubout', '-outform', 'DER'))


password = secrets.token_urlsafe(32)
save('server.json', {
    'listen': '127.0.0.1:4443', 'certificate': str(out / 'server.crt'), 'private_key': str(out / 'server.key'),
    'tun': {'name': 'mesh0', 'addresses': ['100.112.77.1/24', 'fd7a:115c:a1e0:77::1/64'], 'routes': []},
    'peers': [
        {'addresses': ['100.112.77.2', 'fd7a:115c:a1e0:77::2'], 'auth': {'type': 'basic', 'username': 'sing', 'password': password}},
        {'addresses': ['100.112.77.3', 'fd7a:115c:a1e0:77::3'], 'auth': {'type': 'spki', 'public_key': pub('mihomo')},
         'l4_targets': ['127.0.0.1:8041']}]})
save('sing-box.json', {
    'inbounds': [{'type': 'mixed', 'listen': '127.0.0.1', 'listen_port': 1081}],
    'endpoints': [{'type': 'masque-client', 'tag': 'mesh', 'server': '127.0.0.1', 'server_port': 4443,
                   'version': 3, 'disable_version_fallback': False, 'username': 'sing', 'password': password,
                   'tls': {'enabled': True, 'server_name': 'localhost', 'certificate_path': str(out / 'server.crt')}}],
    'outbounds': [{'type': 'direct', 'tag': 'local-service'}],
    'route': {'final': 'mesh', 'rules': [
        # Only expose this demo TCP port to other authenticated mesh peers.
        {'inbound': 'mesh', 'network': 'tcp', 'port': 8041, 'action': 'route',
         'outbound': 'local-service', 'override_address': '127.0.0.1'},
        {'inbound': 'mesh', 'action': 'reject'}]}})
# JSON is a subset of YAML and accepted by mihomo's configuration loader.
mihomo = {
    'mixed-port': 1082, 'mode': 'rule', 'ipv6': True,
    'proxies': [{'name': 'mesh', 'type': 'masque', 'server': '127.0.0.1', 'port': 4443, 'sni': 'localhost',
                 'public-key': pub('server'), 'private-key': b64(openssl('ec', '-in', 'mihomo.key', '-outform', 'DER')),
                 'ip': '100.112.77.3/32', 'ipv6': 'fd7a:115c:a1e0:77::3/128', 'mtu': 1280, 'udp': True}],
    'rules': ['MATCH,mesh']}
save('mihomo.yaml', mihomo)
mihomo['proxies'][0]['network'] = 'h2'
save('mihomo-h2.yaml', mihomo)
mihomo['mixed-port'] = 1083
proxy = mihomo['proxies'][0]
proxy.update(network='h3-l4proxy', udp=False)
for key in ('ip', 'ipv6', 'mtu'):
    del proxy[key]
save('mihomo-l4.yaml', mihomo)
print(out)
