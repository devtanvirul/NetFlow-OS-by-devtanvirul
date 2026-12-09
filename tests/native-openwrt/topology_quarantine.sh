#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Hosted CI only. All interfaces are newly created in disposable namespaces.
set -eu
cd "$(dirname "$0")/../.."
if [ "$#" = 0 ]; then
 [ "$(id -u)" = 0 ] || exit 1
 parent=$(stat -Lc '%d:%i' /proc/self/ns/net)
 exec unshare --net --mount --pid --fork --mount-proc sh "$0" --inside "$parent"
fi
[ "$#" = 2 ] && [ "$1" = --inside ] && [ "$$" = 1 ] &&
 [ "$(stat -Lc '%d:%i' /proc/self/ns/net)" != "$2" ] || exit 1
# Reject inherited interfaces/routes rather than touching an existing network.
python3 - <<'PY'
import json,subprocess
def read(*args):
 return json.loads(subprocess.check_output(args))
assert {x['ifname'] for x in read('ip','-j','link','show')}=={'lo'}
assert not read('ip','-j','-4','route','show','table','main')
assert not read('nft','-j','list','ruleset')['nftables'][1:]
PY
tmp=$(mktemp -d)
stage=namespace-children
trap 'rc=$?; rm -rf "$tmp"; if [ "$rc" != 0 ]; then echo "FAIL: quarantine lab stage $stage (exit $rc)" >&2; fi' EXIT
unshare -n sh -c 'touch "$1"; exec sleep 180' sh "$tmp/a" & a=$!
unshare -n sh -c 'touch "$1"; exec sleep 180' sh "$tmp/b" & b=$!
for i in 1 2 3 4 5; do [ -f "$tmp/a" ] && [ -f "$tmp/b" ] && break; sleep 1; done
[ -f "$tmp/a" ] && [ -f "$tmp/b" ]
left(){ nsenter -t "$a" -n -- "$@"; }
right(){ nsenter -t "$b" -n -- "$@"; }
stage=routed-link-setup
ip link set lo up
left ip link set lo up
right ip link set lo up
ip link add ra type veth peer name la
ip link set la netns "$a"
ip link add rb type veth peer name lb
ip link set lb netns "$b"
ip addr add 192.0.2.1/24 dev ra
ip addr add 198.51.100.1/24 dev rb
ip -6 addr add 2001:db8:1::1/64 dev ra nodad
ip -6 addr add 2001:db8:2::1/64 dev rb nodad
ip link set ra up
ip link set rb up
left ip addr add 192.0.2.2/24 dev la
right ip addr add 198.51.100.2/24 dev lb
left ip -6 addr add 2001:db8:1::2/64 dev la nodad
right ip -6 addr add 2001:db8:2::2/64 dev lb nodad
left ip link set la up
right ip link set lb up
left ip route add default via 192.0.2.1
right ip route add default via 198.51.100.1
left ip -6 route add default via 2001:db8:1::1
right ip -6 route add default via 2001:db8:2::1
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
stage=bridge-link-setup
# Independent L2 path; no routed IP on the bridge.
ip link add ba type veth peer name l2a
ip link set l2a netns "$a"
ip link add bb type veth peer name l2b
ip link set l2b netns "$b"
left ip addr add 203.0.113.2/24 dev l2a
right ip addr add 203.0.113.3/24 dev l2b
left ip link set l2a up
right ip link set l2b up
bridge_up(){
 ip link add "$1" type bridge stp_state 0 forward_delay 0
 ip link set ba master "$1"
 ip link set bb master "$1"
 ip link set "$1" up
 ip link set ba up
 ip link set bb up
}
bridge_up br-old
allow(){ left ping -n -c 3 -i 0.2 -W 2 -w 5 "$@"; }
deny(){
 rc=0
 left ping -n -c 1 -W 1 "$@" >/dev/null || rc=$?
 [ "$rc" = 1 ] || { echo 'FAIL: expected packet timeout, not success or command error'; exit 1; }
}
# Require positive baselines; bounded initial neighbor discovery is allowed.
# Negative packet probes retain original single-packet timeout.
stage=baseline-ipv4
allow -4 198.51.100.2
stage=baseline-ipv6
allow -6 2001:db8:2::2
stage=baseline-l2
allow -4 203.0.113.3
stage=baseline-local
allow -4 192.0.2.1
echo 'PASS: positive routed IPv4/IPv6, L2 and router-local baselines'
stage=atomic-guard-install
guard=qa-review/topology-quarantine.nft
nft -c -f "$guard"
nft -f "$guard"
verify(){
 python3 - <<'PY'
import json,subprocess
for family,table in [('inet','nf_topology_guard'),('bridge','nf_topology_guard_l2')]:
 rows=json.loads(subprocess.check_output(['nft','-j','list','table',family,table]))['nftables']
 objects=[x for x in rows if 'metainfo' not in x]
 assert len(objects)==2 and 'table' in objects[0] and 'chain' in objects[1]
 c=objects[1]['chain']
 assert (c['family'],c['table'],c['name'],c['type'],c['hook'],c['prio'],c['policy'])==(family,table,'forward','filter','forward',-30,'drop')
PY
}
stage=initial-guard-verify
verify
stage=initial-ipv4-deny
deny -4 198.51.100.2
stage=initial-ipv6-deny
deny -6 2001:db8:2::2
stage=initial-l2-deny
deny -4 203.0.113.3
stage=guard-local-allow
allow -4 192.0.2.1
stage=interface-recreation
# Other firewall reload and topology name changes must not remove quarantine.
nft add table inet fw4
nft delete table inet fw4
# Linux can discard global IPv6 addresses on administrative link-down.
# Record only this synthetic fixture's address state and explicitly restore
# the same intended topology while the quarantine remains installed.
ip -6 addr show dev rb scope global
ip link set rb down
ip link set rb name routed-new
ip link set routed-new up
ip -6 addr show dev routed-new scope global
ip -6 addr replace 2001:db8:2::1/64 dev routed-new nodad
ip -6 addr show dev routed-new scope global
verify
ip link set ba nomaster
ip link set bb nomaster
ip link del br-old
bridge_up br-new
stage=recreated-guard-verify
verify
stage=recreated-local-reachability
# Positive local link reachability on both routed links rules out link-down.
allow -4 192.0.2.1
right ping -n -c 3 -i 0.2 -W 2 -w 5 198.51.100.1
right ping -n -6 -c 3 -i 0.2 -W 2 -w 5 2001:db8:2::1
stage=recreated-forwarding-deny
deny -4 198.51.100.2
deny -6 2001:db8:2::2
deny -4 203.0.113.3
stage=atomic-reclose
nft -f "$guard"
verify
deny -4 198.51.100.2
deny -6 2001:db8:2::2
deny -4 203.0.113.3
echo 'PASS: name-independent IPv4/IPv6 and L2 forwarding quarantine after interface recreation and atomic re-close'
stage=post-removal-positive-controls
# Isolated positive controls only. No reusable production open command.
nft delete table inet nf_topology_guard
nft delete table bridge nf_topology_guard_l2
allow -4 198.51.100.2
allow -6 2001:db8:2::2
allow -4 203.0.113.3
echo 'PASS: all paths reachable again in disposable control; local input intentionally not quarantined'
