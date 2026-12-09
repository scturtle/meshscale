#!/usr/bin/env bash
# All network and firewall changes run in a disposable namespace.
set -euo pipefail
if [[ ${1:-} != --inside ]]; then exec unshare -Urn bash "$0" --inside; fi
umask 077
: "${SING_BOX:=sing-box}" "${MIHOMO:=mihomo}"
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
pids=()
blocked_udp=false
cleanup() {
    status=$?
    if "$blocked_udp"; then iptables -D OUTPUT -p udp --dport 4443 -j REJECT || true; fi
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    if (( status != 0 )); then tail -n 25 "$tmp"/*.log >&2 || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
ip link set lo up
python3 "$root/scripts/generate.py" "$tmp/demo"
cd "$tmp/demo"
"${SERVER:-$root/target/debug/meshscale}" server.json >"$tmp/server.log" 2>&1 & pids+=($!)
for i in {1..40}; do ip link show mesh0 >/dev/null 2>&1 && break; sleep 0.1; done
mkdir "$tmp/www"; head -c 262144 /dev/urandom >"$tmp/www/probe"
python3 -m http.server 8040 --bind 100.112.77.1 --directory "$tmp/www" >"$tmp/http.log" 2>&1 & pids+=($!)
python3 -m http.server 8041 --bind 127.0.0.1 --directory "$tmp/www" >"$tmp/peer-service.log" 2>&1 & pids+=($!)
# Try unregistered credentials before legitimate clients take their address leases.
python3 "$root/tests/helpers/interop_profiles.py"
service_count=${#pids[@]}
bad_credentials() {
    local mode=$1 bad_sing bad_mh
    "$SING_BOX" run -c "bad-sing-$mode.json" >"$tmp/bad-sing-$mode.log" 2>&1 & bad_sing=$!; pids+=("$bad_sing")
    "$MIHOMO" -d "$PWD" -f "bad-mihomo-$mode.yaml" >"$tmp/bad-mihomo-$mode.log" 2>&1 & bad_mh=$!; pids+=("$bad_mh")
    for port in 1081 1082; do
        for i in {1..40}; do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done
        if curl -fsS --noproxy '' --socks5 "127.0.0.1:$port" --max-time 2 http://100.112.77.1:8040/probe -o /dev/null 2>/dev/null; then
            echo "unexpected success with invalid credential on $port" >&2; exit 1
        fi
    done
    grep -qi '401' "$tmp/bad-sing-$mode.log"
    grep -Eqi 'access denied|login failed' "$tmp/bad-mihomo-$mode.log"
    kill "$bad_sing" "$bad_mh"; wait "$bad_sing" || true; wait "$bad_mh" || true
    pids=("${pids[@]:0:service_count}")
    echo "$mode: wrong Basic password and unregistered client key rejected"
}
bad_credentials h3
bad_credentials h2
"$SING_BOX" run -c sing-box.json >"$tmp/sing.log" 2>&1 & pids+=($!)
"$MIHOMO" -d "$PWD" -f mihomo.yaml >"$tmp/mihomo.log" 2>&1 & pids+=($!)
probe() {
    local port=$1 url=$2 ok=false
    for i in {1..5}; do
        if curl -fsS --noproxy '' --socks5 "127.0.0.1:$port" --max-time 5 "$url/probe" -o "$tmp/result" && cmp "$tmp/www/probe" "$tmp/result"; then ok=true; break; fi
        sleep 0.5
    done
    "$ok" || exit 1
    echo "SOCKS $port -> $url: 256 KiB OK"
}
check_tunnels() {
    local transport=$1
    probe 1081 http://100.112.77.1:8040
    probe 1082 http://100.112.77.1:8040
    # Peer-to-peer path: mihomo -> hub -> sing-box endpoint -> local service.
    probe 1082 http://100.112.77.2:8041
    probe 1082 'http://[fd7a:115c:a1e0:77::2]:8041'
    python3 "$root/tests/helpers/socks_udp.py"
    for id in 0 1; do grep -q "$transport CONNECT-IP: peer $id" "$tmp/server.log"; done
}
check_tunnels H3
# L4 does not consume the IP address lease of the active H3 client.
mkdir "$tmp/l4"
"$MIHOMO" -d "$tmp/l4" -f "$PWD/mihomo-l4.yaml" >"$tmp/l4.log" 2>&1 & pids+=($!)
probe 1083 http://127.0.0.1:8041
if curl -fsS --noproxy '' --socks5 127.0.0.1:1083 --max-time 3 http://100.112.77.1:8040/probe -o /dev/null; then
    echo 'L4 proxy reached non-allowlisted destination' >&2; exit 1
fi
grep -q '403' "$tmp/l4.log"
echo 'L4 target allowlist enforced'

# Force a new connection with UDP unavailable; the sing-box config still prefers H3.
for pid in "${pids[@]:service_count}"; do kill "$pid"; wait "$pid" || true; done
pids=("${pids[@]:0:service_count}")
iptables -I OUTPUT -p udp --dport 4443 -j REJECT
blocked_udp=true
"$SING_BOX" run -c sing-box.json >"$tmp/sing-h2.log" 2>&1 & pids+=($!)
"$MIHOMO" -d "$PWD" -f mihomo-h2.yaml >"$tmp/mihomo-h2.log" 2>&1 & pids+=($!)
check_tunnels H2
echo 'sing-box H3 -> H2 fallback and mihomo H2 verified'
