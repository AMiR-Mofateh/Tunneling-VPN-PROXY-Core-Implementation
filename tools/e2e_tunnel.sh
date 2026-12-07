#!/usr/bin/env bash
# End-to-end test of the REAL tunnel on a single Linux machine (needs root):
#   server.py runs in the root network namespace (TUN tun0 10.8.0.1 + NAT),
#   client.py runs in network namespace "vpnc", reachable only through a veth
#   pair and with NO default route -- just like the host-only lab VM.
# Checks: TUN up, ping + HTTP through the encrypted tunnel, DNS through the
# tunnel (domain sniffing), user-space fragmentation, admin kick, route
# restore, and multiplexed proxy mode.        Usage: sudo bash tools/e2e_tunnel.sh
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
WORK=$(mktemp -d)
export NO_COLOR=1 PYTHONUNBUFFERED=1
export VPN_DB_PATH="$WORK/e2e.db" VPN_TUNNEL_PSK="e2e-$RANDOM-$RANDOM" VPN_FRAGMENT_SIZE=600
export VPN_WEB_HOST=127.0.0.1 VPN_WEB_PORT=8080
NS="ip netns exec vpnc"
PASS() { echo "  [PASS] $*"; }

cleanup() {
  set +e
  kill $(jobs -p) 2>/dev/null; sleep 1
  ip netns del vpnc 2>/dev/null; ip link del veth-vpn 2>/dev/null
  rm -rf /etc/netns/vpnc
  echo "------------------------------------------------ server log"; cat "$WORK/server.log"
  echo "------------------------------------------------ client logs"; cat "$WORK"/client*.log
}
trap cleanup EXIT

wait_for() { for _ in $(seq 1 60); do if eval "$1" >/dev/null 2>&1; then return 0; fi; sleep 0.5; done; echo "timeout: $1"; return 1; }
api() { curl -s -b "$WORK/cookies" "http://127.0.0.1:8080$1" "${@:2}"; }

echo "== network namespace with a veth link and no default route"
ip netns add vpnc
ip link add veth-vpn type veth peer name veth-cli
ip link set veth-cli netns vpnc
ip addr add 10.99.0.1/24 dev veth-vpn && ip link set veth-vpn up
$NS ip addr add 10.99.0.2/24 dev veth-cli
$NS ip link set veth-cli up
$NS ip link set lo up
mkdir -p /etc/netns/vpnc && echo "nameserver 8.8.8.8" > /etc/netns/vpnc/resolv.conf

echo "== server"
$PY server.py > "$WORK/server.log" 2>&1 &
wait_for "ss -ltn | grep -q ':4444 '"
wait_for "ip addr show tun0 | grep -q 10.8.0.1"
PASS "server is up with tun0 = 10.8.0.1/24"

if $NS curl -s --max-time 4 -o /dev/null http://1.1.1.1; then echo "namespace already has internet?"; exit 1; fi
PASS "without the tunnel the client namespace has no internet"

echo "== TUN client"
$NS $PY client.py --mode tun --server 10.99.0.1 --no-reconnect > "$WORK/client-tun.log" 2>&1 &
TUN_CLIENT=$!
wait_for "$NS ip addr show tun0 | grep -q 10.8.0.2"
PASS "client authenticated (AEAD handshake) and brought up tun0 = 10.8.0.2"

$NS ping -c 3 -W 3 10.8.0.1 > /dev/null
PASS "ICMP to the server's tun address through the tunnel"

code=$($NS curl -sS --max-time 20 -o /dev/null -w '%{http_code}' http://1.1.1.1)
[[ "$code" =~ ^(200|301|302|308)$ ]]
PASS "HTTP to 1.1.1.1 through the tunnel + server NAT (HTTP $code)"

code=$($NS curl -sS --max-time 20 -o /dev/null -w '%{http_code}' https://example.com)
[[ "$code" =~ ^(200|301|302)$ ]]
PASS "DNS (8.8.8.8) + HTTPS to example.com through the tunnel (HTTP $code)"

$NS curl -sS --max-time 30 -o /dev/null https://www.wikipedia.org || true

echo "== control plane checks"
curl -s -c "$WORK/cookies" -o /dev/null -d "username=admin&password=ChangeMeAdmin123" http://127.0.0.1:8080/login
sleep 2
live=$(api /api/live)
echo "$live" | $PY -c '
import json, sys
data = json.load(sys.stdin)
session = data["sessions"][0]
channel = session["channel"]
assert session["mode"] == "tun" and session["virtual_ip"] == "10.8.0.2", session
assert channel["secure"] and channel["suite"] == "aead", channel
assert channel["messages_reassembled"] > 0 or channel["messages_fragmented"] > 0, channel
print("  [PASS] live API: TUN session, AEAD, fragments reassembled:", channel["messages_reassembled"],
      "/ fragmented:", channel["messages_fragmented"])'
api "/api/traffic" | $PY -c '
import json, sys
rows = json.load(sys.stdin)["entries"]
assert any(r["dest_ip"] == "1.1.1.1" for r in rows), rows
assert any((r["domain"] or "").endswith("example.com") for r in rows), rows
print("  [PASS] traffic log has 1.1.1.1 and example.com (domain learned from sniffed DNS)")'

echo "== admin kick"
session_id=$(api /api/live | $PY -c 'import json,sys; print(json.load(sys.stdin)["sessions"][0]["id"])')
csrf=$(api /admin/overview | grep -o 'name="csrf-token" content="[0-9a-f]*"' | grep -o '[0-9a-f]\{20,\}')
api "/api/sessions/$session_id/kick" -X POST -H "X-CSRF-Token: $csrf" | grep -q '"kicked": *true'
wait_for "! kill -0 $TUN_CLIENT"
grep -q "Disconnected by the administrator" "$WORK/client-tun.log"
PASS "kick from the panel reached the client, which exited"
if $NS ip route | grep -q '^default'; then echo "default route left behind"; exit 1; fi
PASS "client restored its routing table"

echo "== multiplexed proxy client"
$NS $PY client.py --mode proxy --server 10.99.0.1 --no-reconnect > "$WORK/client-proxy.log" 2>&1 &
wait_for "$NS ss -ltn | grep -q '127.0.0.1:1080'"
pids=()
for target in http://1.1.1.1 https://example.com https://www.wikipedia.org; do
  $NS curl -sS --max-time 20 -o /dev/null --socks5-hostname 127.0.0.1:1080 "$target" &
  pids+=($!)
done
wait "${pids[@]}" || true
code=$($NS curl -sS --max-time 20 -o /dev/null -w '%{http_code}' --socks5-hostname 127.0.0.1:1080 https://example.com)
[[ "$code" =~ ^(200|301|302)$ ]]
PASS "SOCKS5 requests share one encrypted multiplexed tunnel (HTTP $code)"
grep -q "PROXY·MUX" "$WORK/server.log"
PASS "server registered the client as PROXY·MUX"

echo
echo "ALL END-TO-END CHECKS PASSED"
