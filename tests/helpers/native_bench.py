"""Per-direction counters for the isolated two-node native-client.sh benchmark."""
import json
import math
import re
import subprocess as sp
from tempfile import TemporaryFile


DEST = '100.112.77.4'
NODE1 = ['ip', 'netns', 'exec', 'node1']


def counters():
    result = {}
    for ns in ['node1', 'node2', 'server']:
        prefix = [] if ns == 'server' else ['ip', 'netns', 'exec', ns]
        # Both senders on both long-lived H2 connections, excluding inner iperf sockets.
        lines = sp.check_output(prefix + ['ss', '-HtinO', 'state', 'established',
                                '( sport = :4443 or dport = :4443 )'], text=True).splitlines()
        if len(lines) != (2 if ns == 'server' else 1):
            raise RuntimeError(f'{ns}: expected established H2 sockets: {lines}')
        for line in lines:
            local, peer = line.split()[2:4]
            total = re.search(r'\bretrans:\d+/(\d+)', line)
            result[f'{ns} {local}->{peer} retrans'] = int(total[1]) if total else 0
        devices = ['edge1', 'edge2'] if ns == 'server' else ['wan', 'msmesh0']
        for dev in devices:
            qdiscs = json.loads(sp.check_output(prefix + ['tc', '-s', '-j', 'qdisc', 'show', 'dev', dev]))
            root, = (q for q in qdiscs if q.get('root'))
            result[f'{ns} {dev} root qdisc drops'] = root['drops']
            if dev == 'msmesh0':
                link, = json.loads(sp.check_output(prefix + ['ip', '-s', '-j', 'link', 'show', 'dev', dev]))
                for direction in ['rx', 'tx']:
                    result[f'{ns} TUN {direction} dropped'] = link['stats64'][direction]['dropped']
    return result


def measure(reverse):
    before = counters()
    # 80 probes over ~8 s within the 10 s transfer. Capture all replies without blocking ping.
    with TemporaryFile(mode='w+') as log:
        ping = sp.Popen(NODE1 + ['ping', '-n', '-c', '80', '-i', '.1', '-W', '1', DEST], stdout=log)
        try:
            args = NODE1 + ['iperf3', '-c', DEST, '-t', '10', '-J'] + (['-R'] if reverse else [])
            run = sp.run(args, capture_output=True, text=True, timeout=35)
            if run.returncode:
                raise RuntimeError(run.stderr or run.stdout)
            report = json.loads(run.stdout)
            if 'error' in report:
                raise RuntimeError(report['error'])
            if ping.wait(timeout=10) not in (0, 1):  # 1: no replies
                raise RuntimeError('ping failed')
        finally:
            if ping.poll() is None:
                ping.kill()
            ping.wait()
        log.seek(0)
        samples = sorted(map(float, re.findall(r'time[=<]([\d.]+) ms', log.read())))
    after = counters()
    if before.keys() != after.keys():
        raise RuntimeError('H2 connection or interface changed during measurement')
    p95 = f'{samples[math.ceil(.95 * len(samples)) - 1]:g} ms' if samples else 'n/a'
    print(f"{'down' if reverse else 'up'}: {report['end']['sum_received']['bits_per_second']/1e6:.1f} Mbit/s; "
          f"inner retrans={report['end']['sum_sent']['retransmits']}; ping p95={p95} ({len(samples)}/80)")
    for key in before:
        print(f'  {key}: {after[key] - before[key]}')


if __name__ == '__main__':
    for reverse in (False, True):
        measure(reverse)
