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


cli('init')
assert clients.read(clients.SERVER)['peers'] == []
assert not clients.CLIENTS.exists() and not (tmp / 'endpoint.json').exists()
cli('list')
try:
    cli('add', 'node-a')
except ValueError as exc:
    assert '--host' in str(exc)
else:
    raise AssertionError('first add accepted a missing host')
assert clients.resolve_endpoint('mesh.example.org') == ('mesh.example.org', 443, 'mesh.example.org')
assert clients.resolve_endpoint('[2001:db8::1]:8443') == ('2001:db8::1', 8443, '2001:db8::1')
cli('add', 'node-a', '--host', '192.0.2.5:4443')
cli('add', 'temporary')
folder = clients.CLIENTS / 'temporary'
assert [p.name for p in folder.iterdir()] == ['client.json']
revoked = clients.read(folder / 'client.json')
ep = revoked['peer']
assert (ep['server'], ep['port'], ep['sni']) == ('192.0.2.5', 4443, '192.0.2.5')
cli('add', 'node-b', '--host', '192.0.2.9:4443')
cli('list')
cli('remove', 'temporary')
try:
    cli('init')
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
    assert p['server'] == ('192.0.2.5' if i == 1 else '192.0.2.9')
    assert p['port'] == 4443 and p['ip'] == f'100.112.77.{last}/32'
    assert p['ipv6'] == f'fd7a:115c:a1e0:77::{last}/128'
    assert c['tun'] == {'ipv4': '100.112.77.0/24', 'ipv6': 'fd7a:115c:a1e0:77::/64'}
    assert clients.client_identity(path.parent) == clients.identity(cfg['peers'][i - 1]['auth'])
    if protocol := os.environ.get('NATIVE_NETWORK'):
        p['network'] = protocol
    clients.write(tmp / f'node{i}.json', c)
# Same identity on a second outer path; node1's original TCP connection stays cut.
moved = clients.read(tmp / 'node1.json')
moved['peer']['server'] = '192.0.2.13'
clients.write(tmp / 'node3.json', moved)
wrong = clients.read(tmp / 'node1.json')
wrong['peer']['public-key'] = cfg['peers'][0]['auth']['public_key']
clients.write(tmp / 'wrong.json', wrong)
if protocol := os.environ.get('NATIVE_NETWORK'):
    ep['network'] = protocol
clients.write(tmp / 'revoked.json', revoked)
