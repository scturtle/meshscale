"""Derive H2/L4 and invalid-credential profiles in the disposable demo directory."""
from pathlib import Path
import base64, json, subprocess
sing = json.loads(Path('sing-box.json').read_text())
sing['endpoints'][0]['password'] += '-invalid'
Path('bad-sing-h3.json').write_text(json.dumps(sing))
sing['endpoints'][0].update(version=2, disable_version_fallback=True)
Path('bad-sing-h2.json').write_text(json.dumps(sing))
# Derive the test-only transports before substituting the invalid key.
mh = json.loads(Path('mihomo.yaml').read_text())
proxy = mh['proxies'][0]
Path('mihomo-h2.yaml').write_text(json.dumps(dict(mh, proxies=[dict(proxy, network='h2')])))
l4 = {k: v for k, v in proxy.items() if k not in ('ip', 'ipv6', 'mtu')}
l4.update(network='h3-l4proxy', udp=False)
Path('mihomo-l4.yaml').write_text(json.dumps({**mh, 'mixed-port': 1083, 'proxies': [l4]}))
key = subprocess.check_output(['openssl','ecparam','-name','prime256v1','-genkey','-noout'])
mh['proxies'][0]['private-key'] = base64.b64encode(subprocess.check_output(['openssl','ec','-outform','DER'],input=key)).decode()
Path('bad-mihomo-h3.yaml').write_text(json.dumps(mh))
mh['proxies'][0]['network']='h2'
Path('bad-mihomo-h2.yaml').write_text(json.dumps(mh))
