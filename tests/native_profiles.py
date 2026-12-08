"""Prepare disposable profiles for native-client.sh using the production provisioning code."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

root, tmp = map(Path, sys.argv[1:])
os.umask(0o077)
shutil.copy(root / 'scripts/clients.py', tmp)
sys.path.insert(0, str(tmp))
import clients

cert, key = tmp / 'cert.pem', tmp / 'key.pem'
subprocess.run(['openssl', 'req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1',
                '-nodes', '-keyout', key, '-out', cert, '-subj', '/CN=localhost', '-days', '1'],
               check=True, stderr=subprocess.DEVNULL)
clients.CERT = str(cert)
clients.restart = lambda: None  # no systemd in the namespace


def cli(*args):
    sys.argv = ['clients.py', *args]
    clients.main()


cli('init', 'node-a', '--host', '192.0.2.5', '--port', '4443')
cli('add', 'proxy', 'sing-box')  # exercise a third identity and its removal
cli('add', 'node-b', '--host', '192.0.2.9')
cli('list')
cli('remove', 'proxy')
try:
    cli('init', 'node-a')
except ValueError:
    pass
else:
    raise AssertionError('init overwrote existing server')

cfg = clients.read(clients.SERVER)
cfg.update(listen='0.0.0.0:4443', certificate=str(cert), private_key=str(key))
clients.write(tmp / 'srv.json', cfg)
for i, name, last in [(1, 'node-a', 2), (2, 'node-b', 4)]:
    path = clients.CLIENTS / name / 'client.json'
    c = clients.read(path)
    p = c['peer']
    assert path.stat().st_mode & 0o077 == 0
    assert p['port'] == 4443 and p['ip'] == f'10.77.0.{last}/32'
    assert clients.client_identity(path.parent) == clients.identity(cfg['peers'][i - 1]['auth'])
    if i == 2:  # Check compatibility with previously generated mihomo H2 profiles.
        c = {'proxies': [dict(p, type='masque', network='h2')]}
    clients.write(tmp / f'node{i}.json', c)
wrong = clients.read(tmp / 'node1.json')
wrong['peer']['public-key'] = cfg['peers'][0]['auth']['public_key']
clients.write(tmp / 'wrong.json', wrong)
