#!/bin/sh
# Privileged disposable container with no external network, no host mounts.
set -eu
[ -f /.dockerenv ] && [ "$(id -u)" = 0 ] && [ "$(ip -o link show | wc -l)" -eq 1 ] || exit 1
tmp=$(mktemp -d)
mgmt= client= admin= portal= ubus= transaction= stage=initialization
cleanup(){
 rc=$?
 trap - EXIT
 for pid in "$transaction" "$admin" "$portal" "$ubus" "$mgmt" "$client"; do [ -z "$pid" ] || kill "$pid" 2>/dev/null || :; done
 if [ "$rc" != 0 ]; then printf 'Native lab failed at stage: %s\n' "$stage"; fi
 exit "$rc"
}
trap cleanup EXIT
ow(){ chroot /owrt "$@"; }
# Expose only disposable container proc and basic character devices.
mount -t proc proc /owrt/proc
mount -t tmpfs tmpfs /owrt/tmp
mkdir -p /owrt/tmp/run/ubus /owrt/tmp/lock
for d in null zero random urandom; do
 [ -e "/owrt/dev/$d" ] || touch "/owrt/dev/$d"
 mount --bind "/dev/$d" "/owrt/dev/$d"
done
ip link set lo up
unshare -n sh -c 'touch "$1"; exec sleep 420' sh "$tmp/m.ready" & mgmt=$!
unshare -n sh -c 'touch "$1"; exec sleep 420' sh "$tmp/c.ready" & client=$!
for i in 1 2 3 4 5; do [ -f "$tmp/m.ready" ] && [ -f "$tmp/c.ready" ] && break; sleep 1; done
[ -f "$tmp/m.ready" ] && [ -f "$tmp/c.ready" ]
m(){ nsenter -t "$mgmt" -n -- "$@"; }
c(){ nsenter -t "$client" -n -- "$@"; }
ip link add br-lan type veth peer name m0
ip link set m0 netns "$mgmt"
ip addr add 192.168.1.1/24 dev br-lan
ip link set br-lan up
m ip addr add 192.168.1.2/24 dev m0
m ip link set m0 up
m ip link set lo up
ip link add br-subscriber type bridge
ip link add sub0 type veth peer name c0
ip link set c0 netns "$client"
ip link set sub0 master br-subscriber
ip link set sub0 up
ip addr add 10.77.30.1/24 dev br-subscriber
ip link set br-subscriber up
c ip link set c0 address 04:00:00:00:00:01
c ip addr add 10.77.30.2/24 dev c0
c ip link set c0 up
c ip link set lo up
m ip route add 10.77.30.0/24 via 192.168.1.1
c ip route add 192.168.1.0/24 via 10.77.30.1
ip neigh replace 10.77.30.2 lladdr 04:00:00:00:00:01 nud reachable dev br-subscriber
# Native db-init and crypto; fixture credential through existing private local bootstrap.
mkdir -p /owrt/usr/share/netflow-candidate/db /owrt/usr/libexec/netflow-candidate
cp db/*.sql /owrt/usr/share/netflow-candidate/db/
cp -R integration/openwrt /owrt/usr/share/netflow-candidate/integration
cp out/db-init out/provision out/bootstrap /owrt/usr/libexec/netflow-candidate/
sh packaging/openwrt/web-roots.sh ui out /owrt/usr/share/netflow-candidate/www
ow /usr/libexec/netflow-candidate/db-init
ow /usr/libexec/netflow-candidate/provision --identity >/dev/null
ow /usr/libexec/netflow-candidate/provision --stage-nds
[ "$(stat -c %a /owrt/etc/netflow/opennds.disabled)" = 600 ]
# Generated per-run credential; never echoed or printed.
python3 - "$tmp/password" <<'PY'
import pathlib,secrets,sys
p=pathlib.Path(sys.argv[1]);p.write_text(secrets.token_hex(24)+'\n');p.chmod(0o600)
PY
ow /usr/libexec/netflow-candidate/bootstrap fixture < "$tmp/password"
ow /usr/libexec/netflow-candidate/provision --ready
openssl x509 -inform DER -in /owrt/etc/netflow/identity/admin.crt -out "$tmp/trust.pem"
echo 'PASS: native lab private DB, unique identity and local credential ready'
# Actual fw4 using stock ucode/nft/ubus and exact reviewed includes.
ow /sbin/ubusd & ubus=$!
for i in 1 2 3 4 5; do [ -S /owrt/var/run/ubus/ubus.sock ] && break; sleep 1; done
[ -S /owrt/var/run/ubus/ubus.sock ]
cp -R integration/openwrt/fw4/. /owrt/usr/share/nftables.d/
cat > /owrt/etc/config/firewall <<'EOF'
config defaults
 option input 'REJECT'
 option output 'ACCEPT'
 option forward 'REJECT'
 option flow_offloading '0'
 option flow_offloading_hw '0'
 option auto_includes '1'
config zone
 option name 'management'
 list device 'br-lan'
 option input 'REJECT'
 option output 'ACCEPT'
 option forward 'REJECT'
config zone
 option name 'subscriber'
 list device 'br-subscriber'
 option input 'REJECT'
 option output 'ACCEPT'
 option forward 'REJECT'
config rule 'admin_https'
 option name 'admin-https'
 option src 'management'
 option proto 'tcp'
 option dest_port '443'
 option family 'ipv4'
 option target 'ACCEPT'
config rule
 option name 'portal-http'
 option src 'subscriber'
 option proto 'tcp'
 option dest_port '8080'
 option family 'ipv4'
 option target 'ACCEPT'
EOF
ow /sbin/fw4 print > "$tmp/fw4.nft"
grep -q '90-netflow.nft' "$tmp/fw4.nft"
ow /sbin/fw4 start
nft list set inet fw4 nf_alive >/dev/null
echo 'PASS: actual OpenWrt fw4 rendered and applied exact includes'
# Actual release uhttpd, same two roots and arguments as candidate service.
root=/usr/share/netflow-candidate/www
ow /usr/sbin/uhttpd -f -h "$root/admin" -s 192.168.1.1:443 -C /etc/netflow/identity/admin.crt -K /etc/netflow/identity/admin.key -x /cgi-bin -S -D -n 8 -t 15 >"$tmp/admin.log" 2>&1 & admin=$!
ow /usr/sbin/uhttpd -f -h "$root/portal" -p 10.77.30.1:8080 -x /cgi-bin -S -D -n 8 -t 15 >"$tmp/portal.log" 2>&1 & portal=$!
ready=0
for i in 1 2 3 4 5; do
 kill -0 "$admin" && kill -0 "$portal" || exit 1
 if m curl -fsS --max-time 2 --cacert "$tmp/trust.pem" https://192.168.1.1/ >/dev/null && c curl -fsS --max-time 2 http://10.77.30.1:8080/ >/dev/null; then ready=1; break; fi
 sleep 1
done
[ "$ready" = 1 ]
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" -o /dev/null -w '%{http_code}' https://192.168.1.1/cgi-bin/netflow-admin/customers)" = 401 ]
python3 - "$tmp/password" "$tmp/login" <<'PY'
import json,pathlib,sys
pathlib.Path(sys.argv[2]).write_text(json.dumps(dict(username='fixture',password=pathlib.Path(sys.argv[1]).read_text().strip())))
PY
m curl -fsS --max-time 5 --cacert "$tmp/trust.pem" -H 'Content-Type: application/json' --data-binary @"$tmp/login" https://192.168.1.1/cgi-bin/netflow-admin/login > "$tmp/session"
python3 - "$tmp/session" "$tmp/curl.conf" <<'PY'
import json,pathlib,re,sys
t=json.load(open(sys.argv[1]))['token'];assert re.fullmatch('[0-9a-f]{64}',t)
pathlib.Path(sys.argv[2]).write_text('header = "Authorization: Bearer '+t+'"\n')
PY
m curl -fsS --max-time 5 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" https://192.168.1.1/cgi-bin/netflow-admin/settings/accounting > "$tmp/settings"
python3 -c 'import json,sys;assert json.load(open(sys.argv[1]))["collection_seconds"]==15' "$tmp/settings"
echo 'PASS: actual uhttpd verified TLS, PATH_INFO and bearer Authorization CGI'
m curl -fsS --max-time 5 --cacert "$tmp/trust.pem" https://192.168.1.1/setup.html | grep -q 'Validate network plan'
[ "$(c curl -sS --max-time 3 -o /dev/null -w '%{http_code}' http://10.77.30.1:8080/setup.html)" = 404 ]
python3 - "$tmp/plan" <<'PY'
import json,pathlib,sys
pathlib.Path(sys.argv[1]).write_text(json.dumps(dict(uplink='dhcp',personal_ssid='Fixture LAN',personal_key='fixture-only-password',portal_ssid='Fixture Portal',guest=0,guest_ssid='',guest_key='',isp_user='',isp_password='',wisp_ssid='',wisp_key='',wisp_radio=0,channel24=0,channel5=0)))
PY
m curl -fsS --max-time 5 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/plan" https://192.168.1.1/cgi-bin/netflow-admin/setup/validate > "$tmp/validated"
python3 -c 'import json,sys;assert json.load(open(sys.argv[1]))==dict(validated=True,applied=False,saved=False)' "$tmp/validated"
echo 'PASS: native HTTPS setup wizard route and authenticated validation without activation'
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" -o /dev/null -w '%{http_code}' https://192.168.1.1/cgi-bin/netflow-portal/status)" = 404 ]
[ "$(c curl -sS --max-time 3 -o /dev/null -w '%{http_code}' http://10.77.30.1:8080/cgi-bin/netflow-admin/customers)" = 404 ]
if c curl -fsS --max-time 2 --cacert "$tmp/trust.pem" https://192.168.1.1/ >/dev/null 2>&1; then exit 1; fi
if m curl -fsS --max-time 2 http://10.77.30.1:8080/ >/dev/null 2>&1; then exit 1; fi
c curl -fsSI --max-time 3 http://10.77.30.1:8080/app.js | grep -Ei '^Content-Type:.*(javascript|ecmascript)' >/dev/null
[ "$(c curl -sS --max-time 3 -X POST -o /dev/null -w '%{http_code}' http://10.77.30.1:8080/cgi-bin/netflow-portal/request)" = 403 ]
echo 'PASS: native uhttpd document-root, MIME, CSRF and zone isolation'
# Actual browser, same subscriber namespace, real CGI + SQLite + neighbor.
ip neigh replace 10.77.30.2 lladdr 04:00:00:00:00:01 nud reachable dev br-subscriber
c node /lab/browser.cjs
python3 - <<'PY'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 assert d.execute('select mac,state from devices').fetchall()==[('04:00:00:00:00:01','pending')]
PY
echo 'PASS: real browser portal explicit request persisted through native uhttpd CGI'
ow /sbin/fw4 reload
nft list set inet fw4 nf_alive >/dev/null
m curl -fsS --max-time 3 --cacert "$tmp/trust.pem" https://192.168.1.1/ >/dev/null
c curl -fsS --max-time 3 http://10.77.30.1:8080/ >/dev/null
echo 'PASS: actual fw4 reload retained both isolated web listeners'

# Only the disposable chroot. Real UCI parses/commits candidates; the native
# library publishes all five actual config files. No hardware ports or radios.
stage=uci-fixture
umask 077
mkdir -m 700 /owrt/etc/netflow/uci-journal /owrt/etc/netflow/uci-candidate
touch /owrt/etc/netflow/.native-uci-lab /owrt/etc/netflow/release-enabled
guard_closed(){
 nft list table inet nf_tx_guard >/dev/null &&
 nft list table bridge nf_tx_guard_l2 >/dev/null
}
nft_table_absent(){
 nf_tables=$(nft list tables) || return 1
 nf_rc=0
 printf '%s\n' "$nf_tables" | grep -Fxq "table $1 $2" || nf_rc=$?
 [ "$nf_rc" = 1 ]
}
guard_open(){
 nft_table_absent inet nf_tx_guard &&
 nft_table_absent bridge nf_tx_guard_l2
}
cp /lab/uci-transaction /owrt/usr/libexec/netflow-candidate/uci-transaction
cp /lab/tx-watchdog /owrt/usr/libexec/netflow-candidate/tx-watchdog
if ow /usr/libexec/netflow-candidate/tx-watchdog boot-guard; then exit 1; fi
touch /owrt/etc/netflow/tx-recovery-enabled
if ow /usr/libexec/netflow-candidate/tx-watchdog begin "$(printf '%064d' 1)"; then exit 1; fi
for n in network wireless firewall dhcp opennds; do
 if [ ! -s "/owrt/etc/config/$n" ]; then printf "config fixture 'lab'\n option enabled '0'\n" > "/owrt/etc/config/$n"; fi
 chmod 600 "/owrt/etc/config/$n"
 cp "/owrt/etc/config/$n" "/owrt/etc/netflow/uci-candidate/$n"
done
sha256sum /owrt/etc/config/network /owrt/etc/config/wireless /owrt/etc/config/firewall /owrt/etc/config/dhcp /owrt/etc/config/opennds > "$tmp/original.sums"
# Only edit a harmless firewall rule label in this first real-file test.
# -P disables commit in upstream UCI; -t selects the private savedir without
# disabling commit. Verify the file itself and untouched originals.
stage=uci-stage
mkdir /owrt/tmp/nf-uci-delta
ow /sbin/uci -c /etc/netflow/uci-candidate -t /tmp/nf-uci-delta set 'firewall.admin_https.name=fixture-transaction'
ow /sbin/uci -c /etc/netflow/uci-candidate -t /tmp/nf-uci-delta commit firewall
for n in network wireless firewall dhcp opennds; do
 ow /sbin/uci -c /etc/netflow/uci-candidate -t /tmp/nf-uci-delta show "$n" >/dev/null
 chmod 600 "/owrt/etc/netflow/uci-candidate/$n"
done
tx=/usr/libexec/netflow-candidate/uci-transaction
stage=uci-candidate-readback
[ "$(ow /sbin/uci -c /etc/netflow/uci-candidate -t /tmp/nf-uci-delta get 'firewall.admin_https.name')" = fixture-transaction ]
grep -q 'fixture-transaction' /owrt/etc/netflow/uci-candidate/firewall
sha256sum -c "$tmp/original.sums" >/dev/null
stage=watchdog-ready
chroot /owrt "$tx" watch > "$tmp/transaction.log" 2>&1 & transaction=$!
for i in $(seq 1 10); do grep -q '^READY$' "$tmp/transaction.log" && break; sleep 1; done
grep -q '^READY$' "$tmp/transaction.log"
txid(){ python3 -c 'import secrets;print(secrets.token_hex(32))'; }
stage=uci-publish-call
first_id=$(txid)
printf '\n# fixture topology change\n' >> /owrt/etc/netflow/uci-candidate/network
ow "$tx" stage
if ow "$tx" begin "$first_id"; then exit 1; fi
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
guard_open
cp /owrt/etc/config/network /owrt/etc/netflow/uci-candidate/network
ow "$tx" stage
ow "$tx" begin "$first_id"
guard_closed
# An unrelated fw4 reload must not remove the independent guard.
ow /sbin/fw4 reload
guard_closed
stage=uci-publish-readback
[ "$(ow /sbin/uci get 'firewall.admin_https.name')" = fixture-transaction ]
stage=uci-publish-fw4
nft list set inet fw4 nf_alive >/dev/null
stage=watchdog-timeout
# Inject a temporary lab reload failure after successful publication.
touch /owrt/etc/netflow/uci-journal/.fixture-reload-failure
for i in $(seq 1 35); do
 kill -0 "$transaction"
 grep -q '^RETRY$' "$tmp/transaction.log" && break
 sleep 1
done
grep -q '^RETRY$' "$tmp/transaction.log"
guard_closed
[ -f /owrt/etc/netflow/uci-journal/live.pending ]
if ow /bin/sh /usr/share/netflow-candidate/integration/netflow-tx-guard.sh open; then exit 1; fi
guard_closed
sha256sum -c "$tmp/original.sums" >/dev/null
rm /owrt/etc/netflow/uci-journal/.fixture-reload-failure
for i in $(seq 1 20); do
 kill -0 "$transaction"
 grep -q '^RESTORED$' "$tmp/transaction.log" && break
 sleep 1
done
grep -q '^RESTORED$' "$tmp/transaction.log"
sha256sum -c "$tmp/original.sums" >/dev/null
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
nft list set inet fw4 nf_alive >/dev/null
guard_open
echo 'PASS: independent transaction guard survived fw4 reload and failed rollback, cleared only after recovery'
echo 'PASS: independent watchdog survived injected reload failure and completed actual fw4 rollback'
echo 'PASS: actual UCI five-file publication and autonomous timeout rollback with fw4 reload'
stage=https-confirm
# Actual HTTPS POST through the lab-only authenticated CGI, not a harness bypass.
second_id=$(txid)
ow "$tx" begin "$second_id"
guard_closed
printf '{"transaction_id":"%s"}' "$second_id" > "$tmp/confirm.json"
printf '{"transaction_id":"%s"}' "$first_id" > "$tmp/wrong-id.json"
confirm_url=https://192.168.1.1/cgi-bin/netflow-admin/setup/lab-confirm
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/confirm.json" -o /dev/null -w '%{http_code}' "$confirm_url")" = 401 ]
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://example.invalid' --data-binary @"$tmp/confirm.json" -o /dev/null -w '%{http_code}' "$confirm_url")" = 403 ]
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/wrong-id.json" -o /dev/null -w '%{http_code}' "$confirm_url")" = 409 ]
[ -f /owrt/etc/netflow/uci-journal/live.pending ]
m curl -fsS --max-time 5 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/confirm.json" "$confirm_url" > "$tmp/confirm-result"
python3 -c 'import json,sys;assert json.load(open(sys.argv[1]))==dict(confirmed=True)' "$tmp/confirm-result"
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/confirm.json" -o /dev/null -w '%{http_code}' "$confirm_url")" = 409 ]
[ "$(ow /sbin/uci get 'firewall.admin_https.name')" = fixture-transaction ]
echo 'PASS: actual lab HTTPS transaction-bound confirmation rejected unauthenticated, wrong origin and wrong ID'
stage=https-apply
# Create a separate authenticated admin session for the same actor in the
# disposable DB; knowing a transaction ID must not confer ownership.
python3 - "$tmp/other-admin.conf" <<'PY'
import hashlib,pathlib,secrets,sqlite3,sys,time
token=secrets.token_hex(32)
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute("INSERT INTO admin_sessions VALUES(?,?,?,?,?)",(hashlib.sha256(token.encode()).digest(),'fixture','admin',int(time.time())+600,0))
p=pathlib.Path(sys.argv[1]);p.write_text('header = "Authorization: Bearer '+token+'"\n');p.chmod(0o600)
PY
# Add a real authenticated apply round-trip without replacing the earlier CLI
# timeout, injected failure, confirmation, or replay regression.
apply_url=https://192.168.1.1/cgi-bin/netflow-admin/setup/lab-apply
# Root-only fixture preparation is isolated from the legacy CLI writer.
owner=$(python3 -c 'import hashlib,json,sys;print(hashlib.sha256(json.load(open(sys.argv[1]))["token"].encode()).hexdigest())' "$tmp/session")
writer="/tmp/nf-uci-writer.$owner"
writer_delta="$writer/delta"
mkdir -m 700 "/owrt$writer" /owrt/tmp/nf-stage-writers
mkdir -m 700 "/owrt$writer_delta"
for n in network wireless firewall dhcp opennds; do cp "/owrt/etc/netflow/uci-candidate/$n" "/owrt$writer/$n"; done
publish_http(){
 prep=$(txid)
 input="/owrt/tmp/nf-stage-writers/$owner.$prep"
 generation=$(
  (
   flock -x -n 9
   mkdir -m 700 "$input"
   for n in network wireless firewall dhcp opennds; do
    cp "/owrt$writer/$n" "$input/$n"
    chmod 600 "$input/$n"
   done
   ow "$tx" stage-http "$owner" "$prep"
  ) 9</owrt/tmp/nf-stage-writers
 )
 [ ! -e "$input" ]
 printf '{"generation_id":"%s"}' "$generation" > "$tmp/apply.json"
}
sha256sum /owrt/etc/config/network /owrt/etc/config/wireless /owrt/etc/config/firewall /owrt/etc/config/dhcp /owrt/etc/config/opennds > "$tmp/pre-apply.sums"
ow /sbin/uci -c "$writer" -t "$writer_delta" set 'firewall.admin_https.name=fixture-http-apply'
ow /sbin/uci -c "$writer" -t "$writer_delta" commit firewall
chmod 600 "/owrt$writer/firewall"
publish_http
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 401 ]
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://example.invalid' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 403 ]
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/confirm.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 400 ]
printf '{}' > "$tmp/missing-generation.json"
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/missing-generation.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 400 ]
cp "$tmp/apply.json" "$tmp/stale-generation.json"
publish_http
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/stale-generation.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 409 ]
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/other-admin.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 409 ]
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
# No watcher => no publication.
kill "$transaction"; wait "$transaction" || :; transaction=
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 409 ]
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
chroot /owrt "$tx" watch > "$tmp/http-transaction.log" 2>&1 & transaction=$!
for i in $(seq 1 15); do grep -q '^READY$' "$tmp/http-transaction.log" && break; sleep 1; done
grep -q '^READY$' "$tmp/http-transaction.log"
. /lab/stage-audit-regressions.sh
# Inject a durable audit intent write failure before any configuration side
# effect. A database failure must never publish a configuration.
python3 - <<'PY'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute("CREATE TRIGGER fixture_deny_intent BEFORE INSERT ON admin_audit WHEN NEW.action='setup_apply_intent' BEGIN SELECT RAISE(ABORT,'fixture'); END")
PY
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 500 ]
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
python3 - <<'PY'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute('DROP TRIGGER fixture_deny_intent')
PY
echo 'PASS: failed durable audit intent blocked configuration publication'
# Deterministic revocation between CGI authorization and privileged helper:
# the committed intent itself revokes the fixture sessions, before fork.
python3 - <<'PYREV'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute("CREATE TRIGGER fixture_revoke_apply AFTER INSERT ON admin_audit WHEN NEW.action='setup_apply_intent' BEGIN UPDATE admin_sessions SET revoked=1 WHERE actor='fixture'; END")
PYREV
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 409 ]
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
python3 - <<'PYREV'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute('DROP TRIGGER fixture_revoke_apply')
 d.execute("UPDATE admin_sessions SET revoked=0 WHERE actor='fixture'")
PYREV
echo 'PASS: session revoked after durable apply intent prevented publication'
python3 - <<'PYEXP'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute("CREATE TRIGGER fixture_expire_apply AFTER INSERT ON admin_audit WHEN NEW.action='setup_apply_intent' BEGIN UPDATE admin_sessions SET expires_at=1 WHERE actor='fixture'; END")
PYEXP
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 409 ]
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
python3 - <<'PYEXP'
import sqlite3,time
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute('DROP TRIGGER fixture_expire_apply')
 d.execute("UPDATE admin_sessions SET expires_at=? WHERE actor='fixture'",(int(time.time())+600,))
PYEXP
echo 'PASS: session expired after durable apply intent prevented publication'
# Malformed but root-private staged UCI must be rejected before guard or live writes.
cp "/owrt$writer/firewall" "$tmp/valid-firewall"
printf "\nconfig rule 'unterminated\n" >> "/owrt$writer/firewall"
publish_http
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 409 ]
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
cp "$tmp/valid-firewall" "/owrt$writer/firewall"
chmod 600 "/owrt$writer/firewall"
publish_http
echo 'PASS: malformed private UCI candidate rejected before publication'
ow /sbin/uci -c "$writer" -t "$writer_delta" set 'firewall.@defaults[0].flow_offloading=1'
ow /sbin/uci -c "$writer" -t "$writer_delta" commit firewall
chmod 600 "/owrt$writer/firewall"
publish_http
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 409 ]
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
cp "$tmp/valid-firewall" "/owrt$writer/firewall"
chmod 600 "/owrt$writer/firewall"
publish_http
echo 'PASS: staged offloading bypass rejected before publication'
# Real wall expiry after live files are published, at the guarded pre-reload
# decision. The dedicated root-only fixture is never in production builds.
python3 - <<'PYSLOW'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute("CREATE TRIGGER fixture_slow_expiry AFTER INSERT ON admin_audit WHEN NEW.action='setup_apply_intent' BEGIN UPDATE admin_sessions SET expires_at=CAST(strftime('%s','now') AS INTEGER)+3 WHERE actor='fixture'; END")
PYSLOW
touch /owrt/etc/netflow/uci-journal/.fixture-slow-apply
m curl -sS --max-time 8 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url" > "$tmp/slow-code" & slow_pid=$!
# Observe the live candidate and both guards before the injected delay ends.
for i in $(seq 1 30); do
 if [ -f /owrt/etc/netflow/uci-journal/live.pending ] && grep -q fixture-http-apply /owrt/etc/config/firewall; then break; fi
 sleep 0.1
done
[ -f /owrt/etc/netflow/uci-journal/live.pending ]
grep -q fixture-http-apply /owrt/etc/config/firewall
guard_closed
# A concurrent revocation cannot silently cross the reserved publication
# decision; SQLite must report busy rather than commit behind it.
python3 - <<'PYLOCK'
import sqlite3
with sqlite3.connect("/owrt/etc/netflow/netflow.sqlite",timeout=0.1) as d:
 try:
  d.execute("UPDATE admin_sessions SET revoked=1 WHERE actor='fixture'")
 except sqlite3.OperationalError as e:
  assert e.sqlite_errorcode==sqlite3.SQLITE_BUSY, e
 else:
  raise AssertionError("revocation crossed reserved publication")
PYLOCK
wait "$slow_pid"
[ "$(cat "$tmp/slow-code")" = 409 ]
rm /owrt/etc/netflow/uci-journal/.fixture-slow-apply
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
python3 - <<'PYSLOW'
import sqlite3,time
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 id=d.execute("SELECT subject FROM admin_audit WHERE action='setup_apply_intent' ORDER BY id DESC LIMIT 1").fetchone()[0]
 assert d.execute("SELECT actor,action FROM admin_audit WHERE subject=? AND action IN ('setup_tx_confirmed','setup_tx_rolledback')",(id,)).fetchall()==[('fixture','setup_tx_rolledback')]
 d.execute('DROP TRIGGER fixture_slow_expiry')
 d.execute("UPDATE admin_sessions SET expires_at=? WHERE actor='fixture'",(int(time.time())+600,))
PYSLOW
echo 'PASS: real session expiry during guarded native publication restored exact baseline and audited rollback'
# Retry the previously busy revocation after reservation release. The earlier
# fixture deliberately renewed expiry so 401 now proves revocation, not expiry.
stage=revocation-retry
python3 - <<'PYRETRY'
import sqlite3,time
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite',timeout=0.1) as d:
 assert d.execute("SELECT count(*) FROM admin_sessions WHERE actor='fixture' AND revoked=0 AND expires_at>?",(int(time.time()),)).fetchone()[0]>0
 assert d.execute("UPDATE admin_sessions SET revoked=1 WHERE actor='fixture'").rowcount>0
PYRETRY
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 401 ]
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
# Restore the disposable fixture for the existing independent regressions.
python3 - <<'PYRETRY'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute("UPDATE admin_sessions SET revoked=0 WHERE actor='fixture'")
PYRETRY
echo 'PASS: busy revocation retry committed after reservation and rejected revoked apply without live mutation'
stage=https-apply
m curl -fsS --max-time 8 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" "$apply_url" > "$tmp/apply-result"
python3 - "$tmp/apply-result" "$tmp/http-confirm.json" <<'PY'
import json,re,sys
r=json.load(open(sys.argv[1]))
assert set(r)=={'transaction_id','pending'} and r['pending'] is True and re.fullmatch('[0-9a-f]{64}',r['transaction_id'])
with open(sys.argv[2],'w') as f:json.dump({'transaction_id':r['transaction_id']},f)
PY
guard_closed
[ -f /owrt/etc/netflow/uci-journal/live.pending ]
[ "$(ow /sbin/uci get 'firewall.admin_https.name')" = fixture-http-apply ]
# An independently authenticated session for the same actor cannot confirm.
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/other-admin.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/http-confirm.json" -o /dev/null -w '%{http_code}' "$confirm_url")" = 409 ]
guard_closed
[ -f /owrt/etc/netflow/uci-journal/live.pending ]
touch /owrt/etc/netflow/uci-journal/.fixture-confirm-failure
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/http-confirm.json" -o /dev/null -w '%{http_code}' "$confirm_url")" = 409 ]
guard_closed
[ -f /owrt/etc/netflow/uci-journal/live.pending ]
rm /owrt/etc/netflow/uci-journal/.fixture-confirm-failure
python3 - <<'PYREV'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute("CREATE TRIGGER fixture_revoke_confirm AFTER INSERT ON admin_audit WHEN NEW.action='setup_confirm_intent' BEGIN UPDATE admin_sessions SET revoked=1 WHERE actor='fixture'; END")
PYREV
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/http-confirm.json" -o /dev/null -w '%{http_code}' "$confirm_url")" = 409 ]
guard_closed
[ -f /owrt/etc/netflow/uci-journal/live.pending ]
python3 - <<'PYREV'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute('DROP TRIGGER fixture_revoke_confirm')
 d.execute("UPDATE admin_sessions SET revoked=0 WHERE actor='fixture'")
PYREV
echo 'PASS: session revoked after durable confirm intent retained pending journal'
python3 - <<'PYEXP'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute("CREATE TRIGGER fixture_expire_confirm AFTER INSERT ON admin_audit WHEN NEW.action='setup_confirm_intent' BEGIN UPDATE admin_sessions SET expires_at=1 WHERE actor='fixture'; END")
PYEXP
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/http-confirm.json" -o /dev/null -w '%{http_code}' "$confirm_url")" = 409 ]
guard_closed
[ -f /owrt/etc/netflow/uci-journal/live.pending ]
python3 - <<'PYEXP'
import sqlite3,time
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute('DROP TRIGGER fixture_expire_confirm')
 d.execute("UPDATE admin_sessions SET expires_at=? WHERE actor='fixture'",(int(time.time())+600,))
PYEXP
echo 'PASS: session expired after durable confirm intent retained pending journal'
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 409 ]
m curl -fsS --max-time 5 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/http-confirm.json" "$confirm_url" > "$tmp/http-confirm-result"
python3 -c 'import json,sys;assert json.load(open(sys.argv[1]))==dict(confirmed=True)' "$tmp/http-confirm-result"
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/http-confirm.json" -o /dev/null -w '%{http_code}' "$confirm_url")" = 409 ]
python3 - "$tmp/http-confirm.json" <<'PY'
import json,sqlite3,sys
id=json.load(open(sys.argv[1]))['transaction_id']
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 rows=d.execute("SELECT actor,action FROM admin_audit WHERE subject=? AND action NOT IN ('setup_tx_confirmed','setup_tx_rolledback') ORDER BY id",(id,)).fetchall()
 assert d.execute("SELECT actor,action FROM admin_audit WHERE subject=? AND action IN ('setup_tx_confirmed','setup_tx_rolledback')",(id,)).fetchall()==[('fixture','setup_tx_confirmed')]
 assert all(a=='fixture' for a,_ in rows)
 assert [a for _,a in rows]==['setup_apply_intent','setup_apply_accepted','setup_confirm_intent','setup_confirm_rejected','setup_confirm_intent','setup_confirm_rejected','setup_confirm_intent','setup_confirm_rejected','setup_confirm_intent','setup_confirm_rejected','setup_confirm_intent','setup_confirm_accepted','setup_confirm_intent','setup_confirm_rejected'], rows
PY
python3 - "$tmp/http-confirm.json" "$tmp/apply.json" <<'PYGEN'
import json,sqlite3,sys
id=json.load(open(sys.argv[1]))['transaction_id']
generation=json.load(open(sys.argv[2]))['generation_id']
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 assert d.execute("SELECT actor,subject FROM admin_audit WHERE action='setup_generation_intent' AND substr(subject,1,65)=?",(id+':',)).fetchall()==[('fixture',id+':'+generation)]
PYGEN
echo 'PASS: lab HTTPS apply generated server transaction ID, rejected missing watcher and concurrent apply, and confirmed exactly once'
# Historical outcome readback is distinct from confirmation permission.
status_base=https://192.168.1.1/cgi-bin/netflow-admin/setup/transactions
status_id=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["transaction_id"])' "$tmp/http-confirm.json")
m curl -fsS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/other-admin.conf" "$status_base/$status_id" > "$tmp/status-result"
python3 -c 'import json,sys;assert json.load(open(sys.argv[1]))==dict(transaction_id=sys.argv[2],outcome="confirmed")' "$tmp/status-result" "$status_id"
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" -o /dev/null -w '%{http_code}' "$status_base/$status_id")" = 401 ]
echo 'PASS: authenticated terminal readback after confirmation and replay'
echo 'PASS: durable transaction session ownership and immutable intent/outcome audit across HTTPS requests'
stage=receipt-crash
# Crash the publisher/independent watcher boundary while terminal audit is
# deliberately unavailable. The real configuration rollback must finish,
# but the receipt and guards must survive until SQLite accepts the outcome.
sha256sum /owrt/etc/config/network /owrt/etc/config/wireless /owrt/etc/config/firewall /owrt/etc/config/dhcp /owrt/etc/config/opennds > "$tmp/receipt-prior.sums"
ow /sbin/uci -c "$writer" -t "$writer_delta" set 'firewall.admin_https.name=fixture-receipt'
ow /sbin/uci -c "$writer" -t "$writer_delta" commit firewall
chmod 600 "/owrt$writer/firewall"
publish_http
m curl -fsS --max-time 8 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" "$apply_url" > "$tmp/receipt-apply.json"
python3 - <<'PY'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute("CREATE TRIGGER fixture_deny_terminal BEFORE INSERT ON admin_audit WHEN NEW.action='setup_tx_rolledback' BEGIN SELECT RAISE(ABORT,'fixture'); END")
PY
kill -KILL "$transaction"; wait "$transaction" || :; transaction=
chroot /owrt "$tx" watch > "$tmp/receipt-watch.log" 2>&1 & transaction=$!
for i in $(seq 1 15); do
 kill -0 "$transaction"
 [ -f /owrt/etc/netflow/uci-journal/live.rolledback ] && grep -q '^RETRY$' "$tmp/receipt-watch.log" && break
 sleep 1
done
[ -f /owrt/etc/netflow/uci-journal/live.rolledback ]
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
grep -q '^RETRY$' "$tmp/receipt-watch.log"
sha256sum -c "$tmp/receipt-prior.sums" >/dev/null
guard_closed
# Restart again with the durable receipt already present.
kill -KILL "$transaction"; wait "$transaction" || :; transaction=
chroot /owrt "$tx" watch > "$tmp/receipt-retry.log" 2>&1 & transaction=$!
for i in $(seq 1 15); do grep -q '^RETRY$' "$tmp/receipt-retry.log" && break; sleep 1; done
grep -q '^RETRY$' "$tmp/receipt-retry.log"
guard_closed
[ -f /owrt/etc/netflow/uci-journal/live.rolledback ]
if ow /bin/sh /usr/share/netflow-candidate/integration/netflow-tx-guard.sh open; then exit 1; fi
guard_closed
cp /owrt/etc/netflow/uci-journal/live.rolledback "$tmp/receipt-before-ack"
kill -KILL "$transaction"; wait "$transaction" || :; transaction=
python3 - "$tmp/receipt-apply.json" <<'PY'
import json,sqlite3,sys
id=json.load(open(sys.argv[1]))['transaction_id']
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 assert d.execute("SELECT count(*) FROM admin_audit WHERE subject=? AND action='setup_tx_rolledback'",(id,)).fetchone()==(0,)
 d.execute('DROP TRIGGER fixture_deny_terminal')
 d.execute('DROP INDEX setup_audit_outcome_idx')
 d.execute("WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<400000) INSERT INTO admin_audit(actor,action,subject,recorded_at) SELECT 'fixture','login','fixture',1 FROM seq")
PY
chroot /owrt "$tx" watch > "$tmp/receipt-budget.log" 2>&1 & transaction=$!
for i in $(seq 1 15); do grep -q '^RETRY$' "$tmp/receipt-budget.log" && break; sleep 1; done
grep -q '^RETRY$' "$tmp/receipt-budget.log"
[ -f /owrt/etc/netflow/uci-journal/live.rolledback ]
guard_closed
python3 - "$tmp/receipt-apply.json" <<'PY'
import json,sqlite3,sys
id=json.load(open(sys.argv[1]))['transaction_id']
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 assert d.execute("SELECT count(*) FROM admin_audit WHERE subject=? AND action='setup_tx_rolledback'",(id,)).fetchone()==(0,)
 d.execute("CREATE INDEX setup_audit_outcome_idx ON admin_audit(subject,action,actor) WHERE action IN ('setup_apply_intent','setup_tx_confirmed','setup_tx_rolledback')")
PY
echo 'PASS: bounded legacy audit scan retained receipt and both guards'
for i in $(seq 1 20); do grep -q '^READY$' "$tmp/receipt-budget.log" && break; sleep 1; done
grep -q '^READY$' "$tmp/receipt-budget.log"
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.rolledback ]
sha256sum -c "$tmp/receipt-prior.sums" >/dev/null
python3 - "$tmp/receipt-apply.json" <<'PY'
import json,sqlite3,sys
id=json.load(open(sys.argv[1]))['transaction_id']
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 assert d.execute("SELECT actor,action FROM admin_audit WHERE subject=? AND action IN ('setup_tx_confirmed','setup_tx_rolledback')",(id,)).fetchall()==[('fixture','setup_tx_rolledback')]
PY
rollback_id=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["transaction_id"])' "$tmp/receipt-apply.json")
m curl -fsS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" "$status_base/$rollback_id" > "$tmp/rollback-status"
python3 -c 'import json,sys;assert json.load(open(sys.argv[1]))==dict(transaction_id=sys.argv[2],outcome="rolled_back")' "$tmp/rollback-status" "$rollback_id"
echo 'PASS: authenticated terminal readback after durable rollback reconciliation'
echo 'PASS: independent watchdog retained rollback receipt and guard across audit outage and process restart'
stage=receipt-idempotence
# Model a crash after the durable SQLite commit but before receipt unlink.
# Restore the exact private receipt only with the watcher stopped and guard closed.
kill -KILL "$transaction"; wait "$transaction" || :; transaction=
ow /bin/sh /usr/share/netflow-candidate/integration/netflow-tx-guard.sh close
cp "$tmp/receipt-before-ack" /owrt/etc/netflow/uci-journal/live.rolledback
chmod 600 /owrt/etc/netflow/uci-journal/live.rolledback
if ow /bin/sh /usr/share/netflow-candidate/integration/netflow-tx-guard.sh open; then exit 1; fi
chroot /owrt "$tx" watch > "$tmp/receipt-idempotent.log" 2>&1 & transaction=$!
for i in $(seq 1 20); do grep -q '^READY$' "$tmp/receipt-idempotent.log" && break; sleep 1; done
grep -q '^READY$' "$tmp/receipt-idempotent.log"
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.rolledback ]
python3 - "$tmp/receipt-apply.json" <<'PY'
import json,sqlite3,sys
id=json.load(open(sys.argv[1]))['transaction_id']
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 assert d.execute("SELECT actor,action FROM admin_audit WHERE subject=? AND action IN ('setup_tx_confirmed','setup_tx_rolledback')",(id,)).fetchall()==[('fixture','setup_tx_rolledback')]
PY
echo 'PASS: durable terminal audit replay after commit-before-unlink produced no duplicate'
stage=watchdog-restart
# Test crash recovery without waiting for deadline: restart the watchdog
# after a new transaction and require exact restoration to the confirmed state.
sha256sum /owrt/etc/config/network /owrt/etc/config/wireless /owrt/etc/config/firewall /owrt/etc/config/dhcp /owrt/etc/config/opennds > "$tmp/confirmed.sums"
ow /sbin/uci -c /etc/netflow/uci-candidate -t /tmp/nf-uci-delta set 'firewall.admin_https.name=fixture-crash'
ow /sbin/uci -c /etc/netflow/uci-candidate -t /tmp/nf-uci-delta commit firewall
chmod 600 /owrt/etc/netflow/uci-candidate/firewall
ow "$tx" stage
third_id=$(txid)
ow "$tx" begin "$third_id"
kill -KILL "$transaction"; wait "$transaction" || :; transaction=
touch /owrt/etc/netflow/uci-journal/.fixture-reload-failure
chroot /owrt "$tx" watch > "$tmp/restarted-transaction.log" 2>&1 & transaction=$!
for i in $(seq 1 15); do
 kill -0 "$transaction"
 grep -q '^RETRY$' "$tmp/restarted-transaction.log" && break
 sleep 1
done
grep -q '^RETRY$' "$tmp/restarted-transaction.log"
ready_rc=0; grep -q '^READY$' "$tmp/restarted-transaction.log" || ready_rc=$?; [ "$ready_rc" = 1 ]
guard_closed
[ -f /owrt/etc/netflow/uci-journal/live.pending ]
rm /owrt/etc/netflow/uci-journal/.fixture-reload-failure
for i in $(seq 1 20); do grep -q '^READY$' "$tmp/restarted-transaction.log" && break; sleep 1; done
grep -q '^READY$' "$tmp/restarted-transaction.log"
sha256sum -c "$tmp/confirmed.sums" >/dev/null
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
guard_open
echo 'PASS: watchdog process restart recovered unconfirmed native configuration'
fourth_id=$(txid)
ow "$tx" begin "$fourth_id"
kill -KILL "$transaction"; wait "$transaction" || :; transaction=
chroot /owrt /usr/libexec/netflow-candidate/tx-watchdog watch > "$tmp/candidate-watch.log" 2>&1 & transaction=$!
for i in $(seq 1 20); do grep -q '^READY$' "$tmp/candidate-watch.log" && break; sleep 1; done
grep -q '^READY$' "$tmp/candidate-watch.log"
sha256sum -c "$tmp/confirmed.sums" >/dev/null
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
guard_open
echo 'PASS: release-gated recovery-only candidate watchdog restored actual native UCI files'
kill "$transaction"; wait "$transaction" || :; transaction=

stage=business-browser
# Actual business settings UI on the management network; only the unique lab
# public key is pinned in Chromium (no blanket TLS error bypass).
openssl x509 -in "$tmp/trust.pem" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A > "$tmp/spki"
m node /lab/business-browser.cjs "$tmp/password" "$tmp/spki"
python3 - <<'PY'
import sqlite3
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 assert d.execute('select brand_name,accent,bkash_number,default_fee_minor from business_settings').fetchone()==('Fixture Broadband','#123abc','',42500)
PY
echo 'PASS: native HTTPS browser business settings saved and persisted across sign-in'
