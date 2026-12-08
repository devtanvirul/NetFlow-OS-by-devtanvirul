#!/bin/sh
# Host/CI only; never invoke nft outside a fresh private network namespace.
set -eu
cd "$(dirname "$0")/.."
if [ "${1:-}" != '--inside' ]; then
    for tool in nft ip ping nsenter unshare cc python3 sysctl; do
        command -v "$tool" >/dev/null || { echo "SKIP: missing $tool"; exit 77; }
    done
    parent=$(stat -Lc '%d:%i' /proc/self/ns/net)
    # Requires root on a disposable hosted CI runner, not on a router.
    [ "$(id -u)" = 0 ] || { echo 'SKIP: requires isolated CI root'; exit 77; }
    exec unshare --net --mount --pid --fork --mount-proc sh "$0" --inside "$parent"
fi
[ "$#" = 2 ] && [ "$(stat -Lc '%d:%i' /proc/self/ns/net)" != "$2" ] && [ "$$" = 1 ] || { echo 'Refusing non-isolated execution'; exit 1; }
# PID namespace teardown kills all child processes even on failure.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cc -std=c99 -Os -Wall -Wextra -Werror -pedantic -Isrc src/billing.c src/network.c src/enforce.c src/refresh.c src/usage.c tests/nft_lab_driver.c -lsqlite3 -ljson-c -o "$tmp/driver"
for mode in base deny grant short; do "$tmp/driver" "$mode" > "$tmp/$mode.nft"; done
# Each child stays in its own namespace; no persistent named netns or host links.
unshare -n sh -c 'touch "$1"; exec sleep 300' sh "$tmp/client.ready" & client=$!
unshare -n sh -c 'touch "$1"; exec sleep 300' sh "$tmp/upstream.ready" & upstream=$!
for i in 1 2 3 4 5; do [ -f "$tmp/client.ready" ] && [ -f "$tmp/upstream.ready" ] && break; sleep 1; done
[ -f "$tmp/client.ready" ] && [ -f "$tmp/upstream.ready" ]
cli(){ nsenter -t "$client" -n -- "$@"; }
up(){ nsenter -t "$upstream" -n -- "$@"; }
ip link add br-subscriber type bridge
ip link add sub0 type veth peer name client0
ip link set client0 netns "$client"
ip link set sub0 master br-subscriber
ip addr add 192.0.2.1/24 dev br-subscriber
ip link set br-subscriber up
ip link set sub0 up
cli ip link set client0 address 02:00:00:00:00:01
cli ip addr add 192.0.2.2/24 dev client0
cli ip link set client0 up
cli ip route add default via 192.0.2.1
ip link add wan type veth peer name upstream0
ip link set upstream0 netns "$upstream"
ip addr add 198.51.100.1/24 dev wan
ip link set wan up
up ip addr add 198.51.100.2/24 dev upstream0
up ip link set upstream0 up
up ip route add 192.0.2.0/24 via 198.51.100.1
# Separate private interface checks cross-zone forwarding deny.
ip link add private0 type veth peer name private1
ip link set private1 netns "$upstream"
ip addr add 203.0.113.1/24 dev private0
ip link set private0 up
up ip addr add 203.0.113.2/24 dev private1
up ip link set private1 up
sysctl -w net.ipv4.ip_forward=1
# Avoid reverse-path filtering of the synthetic multi-interface upstream.
up sysctl -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.private1.rp_filter=0
ip link set lo up; cli ip link set lo up; up ip link set lo up
ping -c 1 -W 2 198.51.100.2 >/dev/null
ping -c 1 -W 2 203.0.113.2 >/dev/null
# Test the exact staged fw4 management guard with real TCP packets before
# nf_guard exists. All interfaces are confined to this disposable namespace.
ip link add br-lan type veth peer name mgmt1
ip link set mgmt1 netns "$upstream"
ip addr add 192.168.1.1/24 dev br-lan
ip link set br-lan up
up ip addr add 192.168.1.2/24 dev mgmt1
up ip link set mgmt1 up
{ printf 'table inet fw4 { chain input { type filter hook input priority 0; policy accept;\n'; cat integration/openwrt/fw4/chain-pre/input/90-netflow.nft; printf '}\n}\n'; } > "$tmp/input.nft"
nft -c -f "$tmp/input.nft"
nft -f "$tmp/input.nft"
python3 - "$tmp/listen.ready" <<'PY' &
import socket,sys,pathlib
s=socket.socket();s.bind(('192.168.1.1',443));s.listen(8)
pathlib.Path(sys.argv[1]).touch()
while True:
    c,_=s.accept();c.close()
PY
http_pid=$!
for i in 1 2 3 4 5; do [ -f "$tmp/listen.ready" ] && break; sleep 1; done
[ -f "$tmp/listen.ready" ]
probe='import socket,sys;s=socket.socket();s.settimeout(2);s.bind((sys.argv[1],0));s.connect(("192.168.1.1",443))'
up python3 -c "$probe" 192.168.1.2
if cli python3 -c "$probe" 192.0.2.2; then echo 'FAIL: subscriber reached management'; exit 1; fi
# Force a WAN ingress path to management IP, not the management veth.
up ip route add 192.168.1.1/32 via 198.51.100.1 dev upstream0
if up python3 -c "$probe" 198.51.100.2; then echo 'FAIL: WAN reached management'; exit 1; fi
up ip route del 192.168.1.1/32 via 198.51.100.1 dev upstream0
up python3 -c "$probe" 192.168.1.2
kill "$http_pid"; wait "$http_pid" || :
echo 'PASS: real TCP management listener isolation (LAN allowed, subscriber and WAN denied)'
# Real subscriber TCP isolation, using the exact production-candidate subnet.
ip addr add 10.77.30.1/24 dev br-subscriber
cli ip addr add 10.77.30.2/24 dev client0
python3 - "$tmp/portal.ready" <<'PY' &
import socket,sys,pathlib
s=socket.socket();s.bind(('10.77.30.1',8080));s.listen(8)
pathlib.Path(sys.argv[1]).touch()
while True:
    c,_=s.accept();c.close()
PY
portal_pid=$!
for i in 1 2 3 4 5; do [ -f "$tmp/portal.ready" ] && break; sleep 1; done
[ -f "$tmp/portal.ready" ]
portal_probe='import socket,sys;s=socket.socket();s.settimeout(2);s.bind((sys.argv[1],0));s.connect(("10.77.30.1",8080))'
cli python3 -c "$portal_probe" 10.77.30.2
up ip route add 10.77.30.1/32 via 192.168.1.1 dev mgmt1
if up python3 -c "$portal_probe" 192.168.1.2; then echo 'FAIL: management reached subscriber listener'; exit 1; fi
up ip route replace 10.77.30.1/32 via 198.51.100.1 dev upstream0
if up python3 -c "$portal_probe" 198.51.100.2; then echo 'FAIL: WAN reached subscriber listener'; exit 1; fi
up ip route del 10.77.30.1/32
if cli python3 -c "$portal_probe" 192.0.2.2; then echo 'FAIL: wrong subscriber subnet reached listener'; exit 1; fi
cli python3 -c "$portal_probe" 10.77.30.2
kill "$portal_pid"; wait "$portal_pid" || :
cli ip addr del 10.77.30.2/24 dev client0
ip addr del 10.77.30.1/24 dev br-subscriber
nft delete table inet fw4
echo 'PASS: real TCP subscriber listener isolation (subscriber allowed, management/WAN/wrong subnet denied)'
# Verify forwarding before installing guard so denied probes are meaningful.
cli ping -c 1 -W 2 198.51.100.2 >/dev/null
cli ping -c 1 -W 2 203.0.113.2 >/dev/null
nft -c -f "$tmp/base.nft"
nft -f "$tmp/base.nft"
nft -c -f "$tmp/deny.nft"
nft -f "$tmp/deny.nft"
deny(){ if cli ping -c 1 -W 1 "$@" >/dev/null 2>&1; then echo "FAIL: unexpectedly allowed $*"; exit 1; fi; }
allow(){ cli ping -c 1 -W 2 "$@" >/dev/null; }
count(){ nft -j list counters table inet nf_guard | python3 -c 'import json,sys; a=json.load(sys.stdin)["nftables"]; d={x["counter"]["name"]:x["counter"]["bytes"] for x in a if "counter" in x}; assert set(d)=={"up_1","down_1"}; print(d["up_1"],d["down_1"])'; }
deny 198.51.100.2
nft -c -f "$tmp/grant.nft"; nft -f "$tmp/grant.nft"
allow 198.51.100.2
deny 203.0.113.2
deny 192.0.2.1
cli ip addr add 192.0.2.3/24 dev client0
deny -I 192.0.2.3 198.51.100.2
# Remove the temporary spoof-test alias before subsequent single-binding tests.
cli ip addr del 192.0.2.3/24 dev client0
ip neigh del 192.0.2.3 dev br-subscriber 2>/dev/null || :
before=$(count)
set -- $before; [ "$1" -gt 0 ] && [ "$2" -gt 0 ]
nft -f "$tmp/grant.nft"
[ "$(count)" = "$before" ]
allow 198.51.100.2
after=$(count)
python3 -c 'import sys; a=list(map(int,sys.argv[1].split())); b=list(map(int,sys.argv[2].split())); assert all(y>x for x,y in zip(a,b))' "$before" "$after"
nft -c -f "$tmp/short.nft"; nft -f "$tmp/short.nft"
sleep 3
deny 198.51.100.2
nft -f "$tmp/grant.nft"; allow 198.51.100.2
nft -f "$tmp/deny.nft"; deny 198.51.100.2
echo 'PASS: real nft syntax, default deny, bound IPv4, zone isolation, counter preservation, lease expiry and explicit revocation'
# Exercise the real firmware-candidate runtime, only inside this disposable lab.
mkdir -m 700 "$tmp/state"
python3 - "$tmp/state/netflow.sqlite" <<'PY'
import pathlib, sqlite3, sys, os
p=sys.argv[1]
with sqlite3.connect(p) as db:
    for path in sorted(pathlib.Path('db').glob('00*.sql')):
        db.executescript(path.read_text())
    db.execute("INSERT INTO customers(id,name,kind) VALUES(1,'fixture','free')")
    db.execute("INSERT INTO devices VALUES('02:00:00:00:00:01',1,'approved')")
    db.execute('UPDATE accounting_settings SET collection_seconds=60,checkpoint_seconds=60')
os.chmod(p,0o600)
PY
cc -std=c99 -Os -Wall -Wextra -Werror -pedantic -Isrc "-DNF_STATE_DIR=\"$tmp/state\"" "-DNF_CACHE_DIR=\"$tmp/cache\"" '-DNF_GATEWAY="192.0.2.1"' -DNF_FW4_GATE=1 src/runtime.c src/nds_adapter.c src/usage_buffer.c src/billing.c src/network.c src/neighbor.c src/enforce.c src/refresh.c src/usage.c src/supervisor.c src/service_loop.c -lsqlite3 -ljson-c -o "$tmp/runtime"
# Exercise exact candidate include fragments in a synthetic fw4 table (not fw4 daemon).
reload_fw4(){
    { printf 'destroy table inet fw4\nadd table inet fw4\ntable inet fw4 {\n'; cat integration/openwrt/fw4/table-pre/90-netflow.nft; printf 'chain input { type filter hook input priority 0; policy accept;\n'; cat integration/openwrt/fw4/chain-pre/input/90-netflow.nft; printf '}\nchain forward { type filter hook forward priority 0; policy accept;\n'; cat integration/openwrt/fw4/chain-pre/forward/90-netflow.nft; printf '}\n}\n'; } > "$tmp/fw4.nft"
    nft -c -f "$tmp/fw4.nft"; nft -f "$tmp/fw4.nft"
}
reload_fw4
"$tmp/runtime" --guard
deny 198.51.100.2
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:01 nud reachable dev br-subscriber
"$tmp/runtime" --run & daemon=$!
ready=0
for i in 1 2 3 4 5 6 7 8; do
    kill -0 "$daemon"
    if cli ping -c 1 -W 1 198.51.100.2 >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
done
[ "$ready" = 1 ]
if "$tmp/runtime" --run; then echo 'FAIL: duplicate writer'; exit 1; fi
allow 198.51.100.2
# Freeze service; the independent kernel heartbeat expires before grants refresh.
kill -STOP "$daemon"
sleep 13
deny 198.51.100.2
# Rebuild fw4 with empty health set while service remains stopped.
reload_fw4
deny 198.51.100.2
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:01 nud reachable dev br-subscriber
kill -CONT "$daemon"
ready=0
for i in 1 2 3 4 5 6 7 8; do
    kill -0 "$daemon"
    if cli ping -c 1 -W 1 198.51.100.2 >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
done
[ "$ready" = 1 ]
echo 'PASS: kernel heartbeat expiry and synthetic fw4 reload recovery with 60s collection'
python3 - "$tmp/state/netflow.sqlite" <<'PY'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db:
    db.execute('UPDATE accounting_settings SET collection_seconds=5,checkpoint_seconds=30')
PY
allow 198.51.100.2
sleep 32
python3 - "$tmp/cache/traffic" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1])
a=p.read_text().split()
assert a[0]=='NF1' and int(a[4])==1 and min(int(a[5]),int(a[6]))>0,a
assert p.stat().st_mode & 0o777 == 0o600
PY
echo 'PASS: real traffic cache populated with kernel counters'
python3 - "$tmp/state/netflow.sqlite" <<'PY'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db:
    row=db.execute("SELECT up_bytes,down_bytes FROM usage_buckets WHERE customer_id=1 AND period='day'").fetchone()
    assert row and min(row)>0,row
    db.execute('UPDATE customers SET blocked=1 WHERE id=1')
PY
sleep 6
deny 198.51.100.2
kill -TERM "$daemon"
wait "$daemon"
[ ! -e "$tmp/cache/traffic" ]
nft list table inet nf_boot >/dev/null
deny 198.51.100.2
echo 'PASS: real runtime startup guard, exclusive writer, kernel binding, counter collection, SQLite usage, block reconciliation and shutdown guard'
nft delete table inet fw4
before=$(count)
if "$tmp/runtime" --run; then echo 'FAIL: started without required fw4 gate'; exit 1; fi
[ "$(count)" = "$before" ]
deny 198.51.100.2
echo 'PASS: missing fw4 gate refuses startup without resetting counters'

# Opt-in adapter test: real runtime/nftables with a stateful ndsctl process
# fixture implementing the pinned upstream JSON/command response contract.
# This is not a real openNDS daemon or captive HTTP redirect test.
cat > "$tmp/ndsctl" <<'PY'
#!/usr/bin/python3
import json,pathlib,sys
root=pathlib.Path(__file__).parent
state=root/'nds-state'
log=root/'nds-actions'
mac='02:00:00:00:00:01'
other='02:00:00:00:00:09'
if not state.exists(): state.write_text(json.dumps({mac:'Preauthenticated',other:'Authenticated'}))
states=json.loads(state.read_text())
if sys.argv[1:]==['json']:
    if (root/'nds-bad').exists():
        print('malformed')
    else:
        rows={m:dict(mac=m,ip='192.0.2.2' if m==mac else '192.0.2.9',state=s,gatewayaddress='192.0.2.1:2050',version='11.2.0') for m,s in states.items()}
        print(json.dumps(dict(client_list_length=str(len(rows)),clients=rows)))
elif len(sys.argv)==3 and sys.argv[1] in ('auth','deauth') and sys.argv[2] in states:
    verb,m=sys.argv[1:]
    states[m]='Authenticated' if verb=='auth' else 'Preauthenticated'
    state.write_text(json.dumps(states))
    with log.open('a') as f: f.write(verb+' '+m+'\n')
    print('Client '+m+' '+('authenticated' if verb=='auth' else 'deauthenticated')+'.')
else:sys.exit(2)
PY
chmod 700 "$tmp/ndsctl"
cc -std=c99 -Os -Wall -Wextra -Werror -pedantic -Isrc "-DNF_STATE_DIR=\"$tmp/state\"" "-DNF_CACHE_DIR=\"$tmp/cache\"" '-DNF_GATEWAY="192.0.2.1"' -DNF_NDS_ENABLED=1 "-DNF_NDSCTL_PATH=\"$tmp/ndsctl\"" src/runtime.c src/nds_adapter.c src/usage_buffer.c src/billing.c src/network.c src/neighbor.c src/enforce.c src/refresh.c src/usage.c src/supervisor.c src/service_loop.c -lsqlite3 -ljson-c -o "$tmp/runtime-nds"
python3 - "$tmp/state/netflow.sqlite" <<'PY'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db: db.execute('UPDATE customers SET blocked=0 WHERE id=1')
PY
reload_fw4
"$tmp/runtime-nds" --nds-ready
if "$tmp/runtime" --nds-ready; then echo 'FAIL: non-NDS binary reported daemon readiness'; exit 1; fi
touch "$tmp/nds-bad"
if "$tmp/runtime-nds" --nds-ready; then echo 'FAIL: malformed snapshot reported ready'; exit 1; fi
rm "$tmp/nds-bad"
nft list table inet nf_boot >/dev/null
deny 198.51.100.2
echo 'PASS: strict readiness probe did not clear forwarding guard or accept malformed snapshot'
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:01 nud reachable dev br-subscriber
"$tmp/runtime-nds" --run & daemon=$!
ready=0
for i in 1 2 3 4 5 6 7 8; do
    kill -0 "$daemon"
    if [ -f "$tmp/nds-actions" ] && grep -qx 'auth 02:00:00:00:00:01' "$tmp/nds-actions" && cli ping -c 1 -W 1 198.51.100.2 >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
done
[ "$ready" = 1 ]
[ "$(head -n 1 "$tmp/nds-actions")" = 'deauth 02:00:00:00:00:09' ]
python3 - "$tmp/state/netflow.sqlite" <<'PY'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db: db.execute('UPDATE customers SET blocked=1 WHERE id=1')
PY
ready=0
for i in 1 2 3 4 5 6 7 8; do
    kill -0 "$daemon"
    if grep -qx 'deauth 02:00:00:00:00:01' "$tmp/nds-actions"; then ready=1; break; fi
    sleep 1
done
[ "$ready" = 1 ]
deny 198.51.100.2
python3 - "$tmp/state/netflow.sqlite" <<'PY'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db: db.execute('UPDATE customers SET blocked=0 WHERE id=1')
PY
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:01 nud reachable dev br-subscriber
ready=0
for i in 1 2 3 4 5 6 7 8; do
    kill -0 "$daemon"
    if [ "$(grep -cx 'auth 02:00:00:00:00:01' "$tmp/nds-actions")" -ge 2 ] && cli ping -c 1 -W 1 198.51.100.2 >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
done
[ "$ready" = 1 ]
echo 'PASS: real runtime with ndsctl process fixture, revocation first, block and reauthorization'
touch "$tmp/nds-bad"
sleep 7
deny 198.51.100.2
nft list table inet nf_boot >/dev/null
if wait "$daemon"; then echo 'FAIL: malformed response did not cause runtime failure'; exit 1; fi
echo 'PASS: malformed ndsctl process response fails closed'
# Simulate a daemon losing its session table, then restart the runtime. The
# kernel guard stays in place until a freshly verified authorization succeeds.
rm "$tmp/nds-bad" "$tmp/nds-state"
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:01 nud reachable dev br-subscriber
"$tmp/runtime-nds" --run & daemon=$!
ready=0
for i in 1 2 3 4 5 6 7 8; do
    kill -0 "$daemon"
    if [ "$(grep -cx 'auth 02:00:00:00:00:01' "$tmp/nds-actions")" -ge 3 ] && cli ping -c 1 -W 1 198.51.100.2 >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
done
[ "$ready" = 1 ]
kill -TERM "$daemon"
wait "$daemon"
deny 198.51.100.2
echo 'PASS: process fixture session reset and runtime restart reauthorization'
