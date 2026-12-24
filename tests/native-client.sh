#!/usr/bin/env bash
# Offline Linux test: isolated network stacks, no production identities.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
if [[ ${1:-} != --inside ]]; then exec unshare -Urnm "$0" --inside; fi
export LC_ALL=C
umask 077
mount --make-rprivate /
mount -t tmpfs tmpfs /run  # ip netns names below must never appear on the host
ip link set lo up
w=$(mktemp -d); pids=()
cleanup() {
    rc=$?; trap - EXIT
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || :; done; wait || :
    if ((rc)); then tail -n 12 "$w"/*.log 2>/dev/null || :; fi
    rm -rf "$w"; exit "$rc"
}; trap cleanup EXIT
bins=${BINS:-$root/target/debug}
# node3 is a new network path for node1's identity after a silent disconnect.
for i in 1 2 3; do
    ip netns add "node$i"; ip link add "edge$i" type veth peer name wan netns "node$i"
    ip addr add "192.0.2.$((4*i+1))/30" dev "edge$i"; ip link set "edge$i" up
    ip -n "node$i" addr add "192.0.2.$((4*i+2))/30" dev wan
    ip -n "node$i" link set wan up; ip -n "node$i" link set lo up
done
# Optional throughput run: shape only node1's outer tunnel link, never the TUN.
if [[ -n ${BENCH_DELAY_MS:-} ]]; then
    [[ $BENCH_DELAY_MS =~ ^[0-9]+$ ]] || { echo 'BENCH_DELAY_MS must be a non-negative integer' >&2; exit 1; }
    command -v iperf3 >/dev/null || { echo 'benchmark requires iperf3' >&2; exit 1; }
    if [[ $BENCH_DELAY_MS != 0 ]]; then
        tc qdisc add dev edge1 root netem delay "${BENCH_DELAY_MS}ms" limit 20000
        ip netns exec node1 tc qdisc add dev wan root netem delay "${BENCH_DELAY_MS}ms" limit 20000
    fi
fi
python3 "$root/tests/helpers/native_profiles.py" "$root" "$w"
if [[ -n ${SING_BOX_SERVER:-} ]]; then
    "$SING_BOX_SERVER" run -D "$w" -c "$w/srv.json" >"$w/server.log" 2>&1 & pids+=($!)
else
    export RUNTIME_DIRECTORY="$w"
    "$bins/meshscale" "$w/srv.json" >"$w/server.log" 2>&1 & pids+=($!)
fi
for _ in {1..40}; do if ss -Hlnt 'sport = :4443' |grep -q .; then break; fi; sleep .1; done
if ip netns exec node1 "$bins/meshscale-client" "$w/wrong.json" >"$w/negative.log" 2>&1; then echo 'accepted wrong server pin' >&2; exit 1; fi
grep -q 'pinned TLS handshake' "$w/negative.log"; ! ip -n node1 link show msmesh0 >/dev/null 2>&1 || exit 1
if [[ -f $w/bad-password.json ]]; then
    if timeout 8 ip netns exec node1 "$bins/meshscale-client" "$w/bad-password.json" >"$w/auth.log" 2>&1; then
        echo 'accepted wrong password' >&2; exit 1
    fi
    grep -q 'CONNECT returned 401' "$w/auth.log"
else
    if ip netns exec node1 "$bins/meshscale-client" "$w/revoked.json" >"$w/revoked.log" 2>&1; then
        echo 'accepted revoked client identity' >&2; exit 1
    fi
fi
! ip -n node1 link show msmesh0 >/dev/null 2>&1 || exit 1
start_client() {
    local i=$1
    ip netns exec "node$i" "$bins/meshscale-client" "$w/node$i.json" >"$w/client$i.log" 2>&1 &
    pids+=($!)
    for _ in {1..40}; do
        if ip -n "node$i" link show msmesh0 >/dev/null 2>&1; then return; fi
        sleep .1
    done
    echo "node$i: TUN did not appear" >&2; exit 1
}
start_client 1
node1_pid=$!
start_client 2
# sing-box allocates consecutive addresses; meshscale reserves .3 in this fixture.
last=4
if [[ -n ${SING_BOX_SERVER:-} ]]; then last=3; fi
dest="100.112.77.$last"
for pair in "node1 $last" 'node2 2'; do
    read -r ns other <<<"$pair"
    ip netns exec "$ns" ping -n -c 2 -W 2 "100.112.77.$other" >/dev/null
    ip netns exec "$ns" ping -6 -n -c 2 -W 2 "fd7a:115c:a1e0:77::$other" >/dev/null
    echo "$ns -> peer .$other: IPv4/IPv6 ICMP OK"
done
protocol=${NATIVE_NETWORK:-h2}
if [[ -z ${SING_BOX_SERVER:-} ]]; then
    [[ $(grep -c "${protocol^^} CONNECT-IP: peer .* connected$" "$w/server.log") == 2 ]]
    "$bins/meshscale" peers >"$w/status"
    [[ $(grep -c "online[[:space:]]${protocol^^}" "$w/status") == 2 ]]
fi
# A full MTU packet must fit in one H3 datagram, not just a short ping.
ip netns exec node1 ping -6 -M do -s 1232 -c 1 -W 2 "fd7a:115c:a1e0:77::$last" >/dev/null
# A normal host TCP listener, not a SOCKS port or an inbound forward configured in the client.
ip netns exec node2 python3 -c 'import socket,sys; s=socket.socket();s.bind((sys.argv[2],2222));s.listen();open(sys.argv[1],"w").close();c,_=s.accept();c.sendall(b"mesh-tcp-ok\n");c.close()' "$w/listening" "$dest" & pids+=($!)
for _ in {1..30}; do [[ -f $w/listening ]] && break; sleep .1; done
ip netns exec node1 python3 -c 'import socket,sys; s=socket.create_connection((sys.argv[1],2222),3); assert s.makefile("rb").readline()==b"mesh-tcp-ok\n"' "$dest"; echo 'ordinary inbound host TCP OK'

if [[ -n ${BENCH_DELAY_MS:-} ]]; then
    case ${BENCH_TARGET:-peer} in
        hub)
            [[ -z ${SING_BOX_SERVER:-} ]] || { echo 'hub benchmark requires meshscale server TUN' >&2; exit 1; }
            dst=100.112.77.1; at=();;
        peer) dst=$dest; at=(ip netns exec node2);;
        *) echo 'BENCH_TARGET must be hub or peer' >&2; exit 1;;
    esac
    "${at[@]}" iperf3 -s -B "$dst" >"$w/iperf.log" 2>&1 & pids+=($!)
    for _ in {1..40}; do if "${at[@]}" ss -Hlnt 'sport = :5201' | grep -q .; then break; fi; sleep .1; done
    ip netns exec node1 iperf3 -c "$dst" -t 10 -i 0
    ip netns exec node1 iperf3 -c "$dst" -t 10 -i 0 -R
fi

# The following 409 and keepalive checks apply to meshscale H2 sessions only.
if [[ $protocol != h2 || -n ${SING_BOX_SERVER:-} ]]; then exit 0; fi

# A live peer must not be evicted by a second login with the same credentials.
if timeout 5 ip netns exec node3 "$bins/meshscale-client" "$w/node3.json" >"$w/duplicate.log" 2>&1; then
    echo 'duplicate client unexpectedly succeeded' >&2; exit 1
fi
grep -q 'CONNECT returned 409' "$w/duplicate.log"

# Keep the old link down throughout: neither side can see FIN/RST from the other.
# Allow 30 s idle + 15 s for PING ACK + scheduling slack. node2 stays healthy but idle.
echo 'Checking independent H2 keepalive timeouts (~50 s)...'
ip -n node1 link set wan down
sleep 50
if kill -0 "$node1_pid" 2>/dev/null; then echo 'node1 did not time out' >&2; exit 1; fi
rc=0; wait "$node1_pid" || rc=$?
[[ $rc == 1 ]] || { echo "expected restartable client failure, got $rc" >&2; exit 1; }
"$bins/meshscale" peers >"$w/status"
grep -Eq '^0[[:space:]]offline[[:space:]].*100\.112\.77\.2,' "$w/status"
grep -Eq '^1[[:space:]]online[[:space:]].*100\.112\.77\.4,' "$w/status"
grep -Eq '^[0-9T:Z-]+ H2 CONNECT-IP: peer 0 .* disconnected:' "$w/server.log"
grep -q 'peer 0 .*rejected: duplicate (409)' "$w/server.log"
start_client 3
ip netns exec node3 ping -n -c 2 -W 2 100.112.77.4 >/dev/null
echo 'H2: duplicate rejected, disconnected client exited, same identity reconnected to idle peer OK'
