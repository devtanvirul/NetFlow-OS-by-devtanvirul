#!/bin/sh
# Run only in a disposable privileged container with --network none, no host mounts.
set -eu
[ -f /.dockerenv ] && [ "$(id -u)" = 0 ] && [ "$(ip -o link show | wc -l)" -eq 1 ] || { echo 'Refusing non-isolated daemon lab'; exit 1; }
tmp=$(mktemp -d)
nds= runtime= client= upstream= http=
cleanup(){
  rc=$?
  trap - EXIT
  for pid in "$runtime" "$nds" "$http" "$client" "$upstream"; do [ -z "$pid" ] || kill "$pid" 2>/dev/null || :; done
  if [ "$rc" != 0 ]; then
    echo 'openNDS lab failed'
    # Do not print raw daemon output; it may contain generated FAS credentials.
    grep -Ei 'failed to get option|not found|permission denied|not ready|error|exiting|failed' "$tmp/daemon.log" 2>/dev/null | grep -Eiv 'token|faskey|password|\?fas=|https?://' | tail -n 20 || :
    # Never publish a token, faskey or FAS query; only fixed diagnostic categories.
    if [ -f "$tmp/syslog" ]; then grep -Ei 'routing configuration|exiting|firewall|microhttpd|web server|upstream gateway|dnsmasq|error|IP not allocated|NOT on our subnet|Illegal IP|Illegal MAC|dhcp database' "$tmp/syslog" | grep -Eiv 'token|faskey|password|\?fas=|https?://' | tail -n 35 || :; fi
    if [ -f "$tmp/headers" ]; then grep -iE '^HTTP/|^location:' "$tmp/headers" | cut -d '?' -f 1 || :; fi
  fi
  exit "$rc"
}
trap cleanup EXIT
ip link set lo up
unshare -n sh -c 'touch "$1"; exec sleep 600' sh "$tmp/client.ready" & client=$!
unshare -n sh -c 'touch "$1"; exec sleep 600' sh "$tmp/up.ready" & upstream=$!
for i in 1 2 3 4 5; do [ -f "$tmp/client.ready" ] && [ -f "$tmp/up.ready" ] && break; sleep 1; done
[ -f "$tmp/client.ready" ] && [ -f "$tmp/up.ready" ]
cli(){ nsenter -t "$client" -n -- "$@"; }
up(){ nsenter -t "$upstream" -n -- "$@"; }
ip link add br-subscriber type bridge
ip link add sub0 type veth peer name client0
ip link set client0 netns "$client"
ip link set sub0 master br-subscriber
ip addr add 192.0.2.1/24 dev br-subscriber
ip link set br-subscriber up
ip link set sub0 up
cli ip link set lo up
cli ip link set client0 address 02:00:00:00:00:01
cli ip link set client0 up
ip link add wan type veth peer name upstream0
ip link set upstream0 netns "$upstream"
ip addr add 198.51.100.1/24 dev wan
ip link set wan up
up ip link set lo up
up ip addr add 198.51.100.2/24 dev upstream0
up ip link set upstream0 up
up ip route add 192.0.2.0/24 via 198.51.100.1
ip route add default via 198.51.100.2
sysctl -w net.ipv4.ip_forward=1
# Use only local upstream HTTP and a local FAS. No Internet access or real PII.
up python3 -m http.server 80 --bind 198.51.100.2 >"$tmp/up-http.log" 2>&1 & http=$!
python3 -m http.server 8080 --bind 192.0.2.1 --directory /lab/portal >"$tmp/fas-http.log" 2>&1 &
# Generic Linux upstream reads /etc/config/opennds even without UCI.
mkdir -m 700 "$tmp/identity-state"
cc -std=c99 -Os -Wall -Wextra -Werror -pedantic -Isrc "-DNF_STATE_DIR=\"$tmp/identity-state\"" '-DNF_INTEGRATION_DIR="/lab/integration/openwrt"' src/provision.c src/auth.c -lsqlite3 -lcrypto -o /lab/provision
/lab/provision --identity >/dev/null
/lab/provision --stage-nds
# Only this disposable daemon lab explicitly enables the generated disabled configuration.
umask 077
sed -e "s/option enabled '0'/option enabled '1'/" -e "s/option auto_run '0'/option auto_run '1'/" -e "s/option fasremoteip '10.77.30.1'/option fasremoteip '192.0.2.1'/" "$tmp/identity-state/opennds.disabled" > /etc/config/opennds
echo 'PASS: actual daemon lab uses private generated per-device FAS configuration'
printf "    option gateway_iprange '192.0.2.0/24'\n    option debuglevel '1'\n" >> /etc/config/opennds
# Generic daemon assumes systemd; map only DNS reload/restart to a real
# SysV service in this disposable container. No fake success or host service.
cat > /usr/local/bin/systemctl <<'EOF'
#!/bin/sh
case "$1:$2" in
  reload:dnsmasq) exec /usr/sbin/service dnsmasq force-reload;;
  restart:dnsmasq) exec /usr/sbin/service dnsmasq restart;;
  *) exit 1;;
esac
EOF
chmod 755 /usr/local/bin/systemctl
busybox syslogd -O "$tmp/syslog"
# Upstream v11.2 needs its shell helper in the installed location.
[ -x /usr/lib/opennds/libopennds.sh ]
[ "$(head -n 1 /usr/lib/opennds/libopennds.sh)" = '#!/bin/bash' ]
[ "$(command -v ndscfg)" = /usr/bin/ndscfg ]
[ "$(readlink -f /usr/bin/ndscfg)" = /usr/lib/opennds/ndscfg ]
[ "$(ndscfg get_option_from_config debuglevel)" = 1 ]
echo 'PASS: exact upstream ndscfg helper available on daemon PATH'
# Upstream add_client() requires a real DHCP lease, not a static IP.
cat >> /etc/dnsmasq.conf <<'EOF'
interface=br-subscriber
bind-interfaces
dhcp-range=192.0.2.2,192.0.2.10,255.255.255.0,1h
dhcp-host=02:00:00:00:00:01,192.0.2.2
dhcp-leasefile=/var/lib/misc/dnsmasq.leases
no-resolv
EOF
service dnsmasq start
cli timeout 25 dhclient -4 -1 -v -pf "$tmp/dhclient.pid" -lf "$tmp/dhclient.leases" client0
cli ip -4 addr show dev client0 | grep -F '192.0.2.2/24' >/dev/null
grep -F '02:00:00:00:00:01 192.0.2.2' /var/lib/misc/dnsmasq.leases >/dev/null
echo 'PASS: actual DHCP lease acquired inside isolated client namespace'
start_nds(){
  # Verify generic-Linux script execution before calling the daemon. No key output.
  [ "$(/usr/lib/opennds/libopennds.sh get_option_from_config debuglevel)" = 1 ] || { echo 'FAIL: upstream config helper'; return 1; }
  /usr/bin/opennds -f >"$tmp/daemon.log" 2>&1 & nds=$!
  ready=0
  for i in $(seq 1 60); do
    kill -0 "$nds" || {
      echo 'FAIL: daemon exited during readiness'
      if grep -Fq 'openNDS is already running' "$tmp/daemon.log"; then echo 'DIAG: upstream heartbeat startup refusal'; fi
      break
    }
    if nft list table inet nds_filter >/dev/null 2>&1 && timeout 2 /usr/bin/ndsctl json >"$tmp/snapshot" 2>/dev/null && python3 -c 'import json,sys;assert "clients" in json.load(open(sys.argv[1]))' "$tmp/snapshot" 2>/dev/null; then ready=1; break; fi
    sleep 1
  done
  [ "$ready" = 1 ] || { echo 'FAIL: v11 inet firewall or control socket readiness'; nft list tables; return 1; }
  echo "Actual daemon control socket and nftables table ready"
}
stop_nds(){
  timeout 10 /usr/bin/ndsctl stop >/dev/null
  wait "$nds" || :
  nds=
  # Wait for the old daemon, helper, table and control socket to quiesce.
  for i in $(seq 1 45); do
    if ! pgrep -x opennds >/dev/null && ! pgrep -f '[l]ibopennds.sh' >/dev/null &&
       ! nft list table inet nds_filter >/dev/null 2>&1 &&
       ! timeout 2 /usr/bin/ndsctl status >/dev/null 2>&1; then
      echo 'PASS: daemon shutdown completed before restart'
      return 0
    fi
    sleep 1
  done
  echo 'FAIL: daemon shutdown did not quiesce'
  return 1
}
# v11.2.0 -f explicitly calls the upstream check_heartbeat helper and
# exits while the last heartbeat is within checkinterval, even after stop.
# Observe the official status; never delete or forge its heartbeat.
wait_nds_inactive(){
  for i in $(seq 1 30); do
    rc=0
    state=$(timeout 10 /usr/lib/opennds/libopennds.sh check_heartbeat 2>/dev/null) || rc=$?
    if [ "$rc" = 1 ]; then
      case "$state" in
        'No heartbeat found'|'Time since last heartbeat is '*)
          echo 'PASS: upstream heartbeat permits fresh daemon start'
          return 0;;
      esac
    fi
    sleep 1
  done
  echo 'FAIL: upstream heartbeat did not become inactive'
  return 1
}
probe(){
  # The control socket can become ready before the HTTP listener/rules.
  for i in $(seq 1 8); do
    if cli curl -sS --max-time 3 -D "$tmp/headers" -o /dev/null http://198.51.100.2/ &&
      grep -iE '^location: http://192\.0\.2\.1:8080/index\.html(\?|[[:space:]])' "$tmp/headers" >/dev/null; then return 0; fi
    sleep 1
  done
  return 1
}
start_nds
probe
echo 'PASS: actual pinned openNDS daemon captive HTTP redirect to local FAS'
mkdir -m 700 "$tmp/state"
python3 - "$tmp/state/netflow.sqlite" <<'PY'
import pathlib,sqlite3,sys,os
p=sys.argv[1]
with sqlite3.connect(p) as db:
    for m in sorted(pathlib.Path('db').glob('00*.sql')): db.executescript(m.read_text())
    db.execute("INSERT INTO customers(id,name,kind) VALUES(1,'fixture','free')")
    db.execute("INSERT INTO devices VALUES('02:00:00:00:00:01',1,'approved')")
os.chmod(p,0o600)
PY
cc -std=c99 -Os -Wall -Wextra -Werror -pedantic -Isrc "-DNF_STATE_DIR=\"$tmp/state\"" "-DNF_CACHE_DIR=\"$tmp/cache\"" '-DNF_GATEWAY="192.0.2.1"' -DNF_NDS_ENABLED=1 src/runtime.c src/nds_adapter.c src/usage_buffer.c src/billing.c src/network.c src/neighbor.c src/enforce.c src/refresh.c src/usage.c src/supervisor.c src/service_loop.c -lsqlite3 -ljson-c -o /lab/runtime
{ printf 'table inet fw4 {\n'; cat integration/openwrt/fw4/table-pre/90-netflow.nft; printf 'chain forward { type filter hook forward priority 0; policy accept;\n'; cat integration/openwrt/fw4/chain-pre/forward/90-netflow.nft; printf '}\n}\n'; } > "$tmp/fw4.nft"
nft -f "$tmp/fw4.nft"
# The daemon may still hold its client/control lock while finishing DNS
# work after announcing its socket or answering the first captive request.
# Require consecutive real snapshots within the unchanged runtime deadline.
wait_nds_quiet(){
  stable=0
  for i in $(seq 1 35); do
    kill -0 "$nds" || return 1
    if ! pgrep -f '[l]ibopennds.sh.*auth_restore' >/dev/null && timeout 0.75 /usr/bin/ndsctl json >"$tmp/snapshot" 2>/dev/null &&
      python3 -c 'import json,sys;assert "clients" in json.load(open(sys.argv[1]))' "$tmp/snapshot" 2>/dev/null; then
      stable=$((stable+1))
      [ "$stable" -lt 5 ] || return 0
    else
      stable=0
    fi
    sleep 1
  done
  echo 'FAIL: actual daemon control did not become stable'
  return 1
}
start_runtime(){
  wait_nds_quiet
  # Reuse the actual production-candidate readiness gate in this separate
  # daemon lab; never relax runtime command limits or replace existing tests.
  . /lab/integration/openwrt/netflow-preflight.sh
  nf_nds_wait /lab/runtime /usr/sbin/nft
  echo 'PASS: actual daemon passed strict native readiness gate'
  ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:01 nud reachable dev br-subscriber
  /lab/runtime --run & runtime=$!
}
expect_state(){
  expected=$1
  # Avoid a competing ndsctl call in the runtime's initial policy tick.
  sleep 2
  for i in $(seq 1 10); do
    kill -0 "$runtime" || return 1
    if timeout 2 /usr/bin/ndsctl json >"$tmp/snapshot" 2>/dev/null && python3 - "$tmp/snapshot" "$expected" <<'PY'
import json,sys
try:
    c=json.load(open(sys.argv[1]))['clients'].get('02:00:00:00:00:01',{})
    assert (c.get('state')=='Authenticated') == (sys.argv[2]=='auth')
except (AssertionError,ValueError,KeyError):sys.exit(1)
PY
    then return 0; fi
    sleep 1
  done
  return 1
}
start_runtime
expect_state auth
[ "$(cli curl -fsS --max-time 5 -o "$tmp/upstream.body" -w '%{http_code}' http://198.51.100.2/)" = 200 ]
grep -q 'Directory listing' "$tmp/upstream.body"
echo 'PASS: actual openNDS authentication via native NetFlow adapter'
# Real authorized packets must still be denied by the independent transaction
# guard, even while the normal runtime continues refreshing its leases.
# These marker files are synthetic and exist ONLY in this disposable container.
mkdir -m 700 /etc/netflow /etc/netflow/uci-journal
touch /etc/netflow/release-enabled
guard=/lab/integration/openwrt/netflow-tx-guard.sh
sh "$guard" close
touch /etc/netflow/uci-journal/live.pending
if sh "$guard" open; then echo 'FAIL: pending transaction allowed guard removal'; exit 1; fi
sleep 6
kill -0 "$runtime"
nft list table inet nf_tx_guard >/dev/null
nft list table bridge nf_tx_guard_l2 >/dev/null
if cli curl -fsS --max-time 3 -o "$tmp/tx-blocked.body" http://198.51.100.2/ && grep -q 'Directory listing' "$tmp/tx-blocked.body"; then
  echo 'FAIL: approved customer forwarded during pending transaction'; exit 1
fi
# Require evidence of actual packet drops, not just a connection timeout.
nft -j list chain inet nf_tx_guard forward > "$tmp/tx-counters.json"
python3 - "$tmp/tx-counters.json" <<'PY'
import json,sys
data=json.load(open(sys.argv[1]))
assert sum(e.get('counter',{}).get('packets',0) for x in data['nftables'] for e in x.get('rule',{}).get('expr',[]))>0
PY
rm /etc/netflow/uci-journal/live.pending
sh "$guard" open
[ "$(cli curl -fsS --max-time 5 -o "$tmp/tx-recovered.body" -w '%{http_code}' http://198.51.100.2/)" = 200 ]
grep -q 'Directory listing' "$tmp/tx-recovered.body"
echo 'PASS: actual approved openNDS customer denied by independent transaction guard and restored after clearance'
python3 - "$tmp/state/netflow.sqlite" <<'PY'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db: db.execute('UPDATE customers SET blocked=1 WHERE id=1')
PY
expect_state deny
if cli curl -fsS --max-time 3 -o "$tmp/blocked.body" http://198.51.100.2/ && grep -q 'Directory listing' "$tmp/blocked.body"; then echo 'FAIL: blocked customer reached upstream'; exit 1; fi
kill -0 "$runtime" || { echo 'FAIL: policy runtime exited during revocation'; exit 1; }
echo 'PASS: actual daemon revocation and upstream denial with runtime alive'
kill -TERM "$runtime"; wait "$runtime"; runtime=
stop_nds
if /lab/runtime --nds-ready; then echo 'FAIL: stopped daemon reported ready'; exit 1; fi
echo 'PASS: stopped daemon rejected by native readiness probe'
wait_nds_inactive
start_nds
# Keep policy fail-closed on restart; restart runtime and let fresh CPD establish a client.
python3 - "$tmp/state/netflow.sqlite" <<'PY'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db: db.execute('UPDATE customers SET blocked=0 WHERE id=1')
PY
# A closed forwarding gate can prevent the captive probe until the runtime
# installs its exact policy. Start the guarded writer, then probe if needed.
start_runtime
sleep 2
probe
expect_state auth
[ "$(cli curl -fsS --max-time 5 -o "$tmp/upstream.body" -w '%{http_code}' http://198.51.100.2/)" = 200 ]
grep -q 'Directory listing' "$tmp/upstream.body"
echo 'PASS: actual daemon restart and approved customer reauthorization'
kill -TERM "$runtime"; wait "$runtime"; runtime=
stop_nds
