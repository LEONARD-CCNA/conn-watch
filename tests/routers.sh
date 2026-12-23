#!/bin/bash
# Builds four computers in a row out of Linux network namespaces, and traces from the first to the last.
# Needs root and iproute2:  sudo tests/routers.sh python3
set -euo pipefail
python=${1:-python3}
names=(here router1 router2 there)
clean() { for n in "${names[@]}"; do ip netns del "cw-$n" 2>/dev/null || true; done; }
trap clean EXIT
clean
for n in "${names[@]}"; do ip netns add "cw-$n"; ip -n "cw-$n" link set lo up; done
for i in 1 2 3; do
  left=cw-${names[i - 1]} right=cw-${names[i]}
  ip link add "cw-l$i" netns "$left" type veth peer name "cw-r$i" netns "$right"
  ip -n "$left" addr add "10.77.$i.1/24" dev "cw-l$i"; ip -n "$right" addr add "10.77.$i.2/24" dev "cw-r$i"
  ip -n "$left" addr add "fd77:$i::1/64" dev "cw-l$i" nodad; ip -n "$right" addr add "fd77:$i::2/64" dev "cw-r$i" nodad
  ip -n "$left" link set "cw-l$i" up; ip -n "$right" link set "cw-r$i" up
done
for n in router1 router2; do ip netns exec "cw-$n" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.icmp_ratelimit=0 net.ipv6.icmp.ratelimit=0; done
ip -n cw-here route add default via 10.77.1.2; ip -n cw-here -6 route add default via fd77:1::2
ip -n cw-router1 route add default via 10.77.2.2; ip -n cw-router1 -6 route add default via fd77:2::2
ip -n cw-router2 route add 10.77.1.0/24 via 10.77.2.1; ip -n cw-router2 -6 route add fd77:1::/64 via fd77:2::1
ip -n cw-there route add default via 10.77.3.1; ip -n cw-there -6 route add default via fd77:3::1

check() {
  found=$(ip netns exec cw-here "$python" -m connwatch --history /tmp/cw-routers.sqlite3 trace "$1" --no-whois) || { echo "$found"; exit 1; }
  echo "$found"
  [ "$(echo "$found" | awk 'NR > 1 {print $2}' | xargs)" = "$2" ] || { echo "expected $2"; exit 1; }
}
check 10.77.3.2 "10.77.1.2 10.77.2.2 10.77.3.2"
check fd77:3::2 "fd77:1::2 fd77:2::2 fd77:3::2"

ip -n cw-router2 route del 10.77.3.0/24
found=$(ip netns exec cw-here "$python" -m connwatch --history /tmp/cw-routers.sqlite3 trace 10.77.3.2 --no-whois) && exit 1
echo "$found"
echo "$found" | grep -q "stopped: this router has no way on"
rm -f /tmp/cw-routers.sqlite3
