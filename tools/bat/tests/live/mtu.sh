#!/usr/bin/env bash
# Builds a small network with a narrow link in the middle, as a VPN does, and checks what Bat says when
# large packets are reported as too big and when they vanish. Needs root and iproute2; used on a CI runner.
#   this computer 10.50.0.1 --- 10.50.0.2 r1 --(MTU 1400)-- r2 10.60.0.1 --- 10.60.0.2 server
set -euo pipefail
[ -n "${GITHUB_ACTIONS:-}" ] || { echo "This test changes the network. It runs only on a GitHub Actions runner."; exit 1; }
cd "$(dirname "$0")/../.."
work=$(mktemp -d)

for n in r1 r2 server; do ip netns add $n; ip -n $n link set lo up; done
ip link add name bat0 type veth peer name left0 netns r1
ip -n r1 link add name right0 type veth peer name left0 netns r2
ip -n r2 link add name right0 type veth peer name left0 netns server
ip addr add 10.50.0.1/24 dev bat0; ip link set dev bat0 up
ip -n r1 addr add 10.50.0.2/24 dev left0; ip -n r1 addr add 10.55.0.1/24 dev right0
ip -n r2 addr add 10.55.0.2/24 dev left0; ip -n r2 addr add 10.60.0.1/24 dev right0
ip -n server addr add 10.60.0.2/24 dev left0
ip -n r1 link set dev left0 up; ip -n r1 link set dev right0 mtu 1400 up
ip -n r2 link set dev left0 mtu 1400 up; ip -n r2 link set dev right0 up
ip -n server link set dev left0 up
ip route add 10.60.0.0/24 via 10.50.0.2
ip -n r1 route add 10.60.0.0/24 via 10.55.0.2
ip -n r2 route add 10.50.0.0/24 via 10.55.0.1
ip -n server route add default via 10.60.0.1
for n in r1 r2; do ip netns exec $n sysctl -qw net.ipv4.ip_forward=1; done

# A certificate chain large enough to need full-size packets
openssl req -x509 -newkey rsa:4096 -nodes -keyout "$work/key" -out "$work/cert" -subj /CN=server -days 2 2>/dev/null
for _ in 1 2 3 4; do cat "$work/cert"; done > "$work/chain"
ip netns exec server openssl s_server -accept 8443 -key "$work/key" -cert "$work/cert" -cert_chain "$work/chain" -quiet >/dev/null 2>&1 &
sleep 1

check() {   # title, expected cause, expected answer
    ip route flush cache; ip netns exec server ip route flush cache
    pwsh -NoProfile -File Bat.ps1 tls://10.60.0.2:8443 -NoProxy -TimeoutMs 2000 -Json "$work/$2.json"
    jq -c '{answer, cause, headline, packet: .targets[0].largestPacket}' "$work/$2.json"
    [ "$(jq -r .cause "$work/$2.json")" = "$2" ] && [ "$(jq -r .answer "$work/$2.json")" = "$3" ] || { echo "FAILED: $1"; exit 1; }
}

echo "== Routers say that packets are too big: the connection works"
check "path MTU discovery" tls-untrusted no
echo "== The same link, but the messages are filtered: large packets vanish"
for n in r1 r2; do ip netns exec $n iptables -A OUTPUT -p icmp --icmp-type fragmentation-needed -j DROP; done
check "black hole" mtu yes
[ "$(jq -r '.targets[0].largestPacket' "$work/mtu.json")" = 1400 ] || { echo "FAILED: wrong size"; exit 1; }
echo "== The same, on a computer that already has a smaller limit of its own, as with a VPN adapter"
ip link set dev bat0 mtu 1450
check "black hole behind a VPN" mtu yes
[ "$(jq -r '.targets[0].largestPacket' "$work/mtu.json")" = 1400 ] || { echo "FAILED: wrong size"; exit 1; }
ip link set dev bat0 mtu 1500
echo "== Port filtered on the path, server on"
ip netns exec r2 iptables -A FORWARD -p tcp --dport 8443 -j DROP
check "filtered port" tcp-filtered yes
echo "All checks passed"
