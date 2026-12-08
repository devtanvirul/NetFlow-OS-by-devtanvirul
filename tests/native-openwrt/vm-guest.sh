#!/bin/sh
# This file may ONLY execute inside the disposable, NIC-less x86 QEMU image.
set -eu
stage=guard
trap 'rc=$?; if [ "$rc" != 0 ]; then echo "FAIL: guest stage $stage"; case "$stage" in web-start-*|reboot-web-procd) web_diagnostics || :;; esac; fi' EXIT
[ "$(uname -m)" = x86_64 ] && [ -f /root/.netflow-qemu-fixture ] || exit 1
# Some OpenWrt x86 kernels omit DMI sysfs; require hypervisor or QEMU DMI.
{ grep -q hypervisor /proc/cpuinfo || grep -Eiq 'QEMU|Standard PC' /sys/class/dmi/id/product_name 2>/dev/null; } || exit 1
[ "$(readlink /proc/1/exe)" = /sbin/procd ] || { echo 'FAIL: PID 1 is not native procd'; exit 1; }
echo 'PASS: disposable QEMU guest and native procd PID 1 verified'
# Failure-only, fixed labels; never print credentials, configuration or ubus argv.
web_probe(){
 label=$1
 shift
 if "$@" >/dev/null 2>&1; then echo "DIAG: $label ok"; else echo "DIAG: $label failed"; fi
}
web_diagnostics(){
 web_probe release-marker test -f /etc/netflow/release-enabled
 web_probe identity-check /usr/libexec/netflow-candidate/provision --check
 web_probe admin-cgi test -x /usr/share/netflow-candidate/www/admin/cgi-bin/netflow-admin
 web_probe portal-cgi test -x /usr/share/netflow-candidate/www/portal/cgi-bin/netflow-portal
 web_probe firewall-preflight sh -c '. /usr/share/netflow-candidate/integration/netflow-preflight.sh && nf_preflight /sbin/uci /usr/share/nftables.d /usr/share/netflow-candidate/integration/fw4'
 web_probe admin-address sh -c "ip -4 addr show br-lan | grep -Fq '192.168.1.1/24'"
 web_probe portal-address sh -c "ip -4 addr show br-subscriber | grep -Fq '10.77.30.1/24'"
 web_probe stock-disabled sh -c 'for link in /etc/rc.d/S*uhttpd; do [ ! -e "$link" ] && [ ! -L "$link" ] || exit 1; done'
 web_probe stock-not-running sh -c 'stock=$(ubus call service list "{\"name\":\"uhttpd\"}") || exit 1; rc=0; printf "%s\n" "$stock" | grep -Eq "\"running\"[[:space:]]*:[[:space:]]*true" || rc=$?; [ "$rc" = 1 ]'
 web_probe web-two-running sh -c 'state=$(ubus call service list "{\"name\":\"netflow-web\"}") || exit 1; [ "$(printf "%s\n" "$state" | grep -c "\"running\": true")" = 2 ]'
 web_probe web-process pidof uhttpd
}
web_pids(){
 raw_pids=$(pidof uhttpd) || return 1
 set -- $raw_pids
 [ "$#" = 2 ] || return 1
 case "$1" in ''|0|*[!0-9]*) return 1;; esac
 case "$2" in ''|0|*[!0-9]*) return 1;; esac
 [ "$1" != "$2" ] || return 1
 printf '%s\n' "$1 $2"
}
web_replaced(){
 for prior_pid in $1; do
  for next_pid in $2; do
   [ "$prior_pid" != "$next_pid" ] || return 1
  done
 done
}
wait_web(){
 web_ready_pids=
 for i in $(seq 1 25); do
  if ubus call service list '{"name":"netflow-web"}' > /tmp/netflow-service.json &&
     [ "$(grep -c '"running": true' /tmp/netflow-service.json)" = 2 ] &&
     web_ready_pids=$(web_pids); then return 0; fi
  sleep 1
 done
 return 1
}
nft_table_absent(){
 nf_tables=$(nft list tables) || return 1
 nf_rc=0
 printf '%s\n' "$nf_tables" | grep -Fxq "table $1 $2" || nf_rc=$?
 [ "$nf_rc" = 1 ]
}
wait_tx(){
 for i in $(seq 1 25); do
  if ubus call service list '{"name":"netflow-tx-watchdog"}' | grep -q '"running": true' &&
     nft_table_absent inet nf_tx_guard &&
     nft_table_absent bridge nf_tx_guard_l2 &&
     [ ! -e /etc/netflow/uci-journal/live.pending ] &&
     [ ! -L /etc/netflow/uci-journal/live.pending ] &&
     [ ! -e /etc/netflow/uci-journal/live.confirmed ] && [ ! -L /etc/netflow/uci-journal/live.confirmed ] &&
     [ ! -e /etc/netflow/uci-journal/live.rolledback ] && [ ! -L /etc/netflow/uci-journal/live.rolledback ]; then return 0; fi
  sleep 1
 done
 return 1
}
prepare_pending(){
 stage=pending-fixture
 umask 077
 mkdir -p /etc/netflow/uci-candidate
 chmod 700 /etc/netflow/uci-candidate
 touch /etc/netflow/.native-uci-lab
 for n in network wireless firewall dhcp opennds; do
   if [ ! -s "/etc/config/$n" ]; then
     printf "config fixture 'lab'\n option enabled '0'\n" > "/etc/config/$n"
   fi
   chmod 600 "/etc/config/$n"
   cp "/etc/config/$n" "/etc/netflow/uci-candidate/$n"
 done
 sha256sum /etc/config/network /etc/config/wireless /etc/config/firewall /etc/config/dhcp /etc/config/opennds > /root/netflow-prior.sums
 # Change only a harmless firewall label, preserving actual topology.
 printf '\n# unconfirmed fixture transaction\n' >> /etc/netflow/uci-candidate/firewall
 uci -c /etc/netflow/uci-candidate show firewall >/dev/null
 /usr/libexec/netflow-candidate/uci-transaction stage
 id="$(head -c 32 /dev/urandom | hexdump -v -e '1/1 "%02x"')"
 if [ "${1:-}" = owned ]; then
   owner="$(head -c 32 /dev/urandom | hexdump -v -e '1/1 "%02x"')"
   /usr/libexec/netflow-candidate/uci-transaction begin-owned-fixture "$id" "$owner"
   # The private marker must contain ID and owner in a single durable record.
   awk 'NF==3 && length($2)==64 && length($3)==64 {ok=1} END{exit !ok}' /etc/netflow/uci-journal/live.pending
 else
   /usr/libexec/netflow-candidate/uci-transaction begin "$id"
 fi
 [ -s /etc/netflow/uci-journal/live.pending ]
 grep -q 'unconfirmed fixture transaction' /etc/config/firewall
 nft list table inet nf_tx_guard >/dev/null
 nft list table bridge nf_tx_guard_l2 >/dev/null
}
assert_restored(){
 wait_tx
 sha256sum -c /root/netflow-prior.sums >/dev/null
 ! grep -q 'unconfirmed fixture transaction' /etc/config/firewall
}
if [ "$1" = setup ]; then
 stage=bridge-package
 # OpenWrt authenticates repository packages via its signed APKv3 index;
 # the individual package may be unsigned. Pin both downloads on the host,
 # verify the original index with guest trust keys and install by repository
 # name so apk verifies the index-bound package digest. No trust bypass.
 apk --no-network verify /root/bridge-repo/packages.adb
 apk --no-network --repositories-file /dev/null --repository /root/bridge-repo/packages.adb add 'kmod-nft-bridge=6.12.112-r1'
 modprobe nft_meta_bridge
 echo 'PASS: matching guest bridge module installed from verified signed repository index'
 stage=stock-stop
 /etc/init.d/uhttpd stop
 /etc/init.d/uhttpd disable
 cat > /etc/config/network <<'EOF'
config interface 'loopback'
 option device 'lo'
 option proto 'static'
 option ipaddr '127.0.0.1'
 option netmask '255.0.0.0'
config device
 option name 'br-lan'
 option type 'bridge'
 option bridge_empty '1'
config interface 'lan'
 option device 'br-lan'
 option proto 'static'
 option ipaddr '192.168.1.1'
 option netmask '255.255.255.0'
 option force_link '1'
config device
 option name 'br-subscriber'
 option type 'bridge'
 option bridge_empty '1'
config interface 'subscriber'
 option device 'br-subscriber'
 option proto 'static'
 option ipaddr '10.77.30.1'
 option netmask '255.255.255.0'
 option force_link '1'
EOF
 cat > /etc/config/firewall <<'EOF'
config defaults
 option input 'REJECT'
 option output 'ACCEPT'
 option forward 'REJECT'
 option flow_offloading '0'
 option flow_offloading_hw '0'
 option auto_includes '1'
config zone
 option name 'lan'
 list network 'lan'
 option input 'REJECT'
 option output 'ACCEPT'
 option forward 'REJECT'
config zone
 option name 'subscriber'
 list network 'subscriber'
 option input 'REJECT'
 option output 'ACCEPT'
 option forward 'REJECT'
config rule
 option src 'lan'
 option proto 'tcp'
 option dest_port '443'
 option family 'ipv4'
 option target 'ACCEPT'
config rule
 option src 'subscriber'
 option proto 'tcp'
 option dest_port '8080'
 option family 'ipv4'
 option target 'ACCEPT'
EOF
 stage=network
 /etc/init.d/network restart
 cp -R /usr/share/netflow-candidate/integration/fw4/. /usr/share/nftables.d/
 stage=firewall
 /etc/init.d/firewall restart
 stage=provision
 /usr/libexec/netflow-candidate/db-init
 /usr/libexec/netflow-candidate/provision --identity >/dev/null
 /usr/libexec/netflow-candidate/provision --stage-nds
 # Unique fixture credential, never written to a log or passed in argv.
 { head -c 24 /dev/urandom | hexdump -v -e '1/1 "%02x"'; echo; } | /usr/libexec/netflow-candidate/bootstrap fixture
 /usr/libexec/netflow-candidate/provision --ready
 # Activation marker and active scripts are guest-only. Never bundled in APK.
 stage=register
 umask 077
 touch /etc/netflow/release-enabled /etc/netflow/tx-recovery-enabled
 mkdir -m 700 /etc/netflow/uci-journal
 for name in netflow-db netflow-web netflow-tx-early netflow-tx-watchdog; do
   cp "/usr/share/netflow-candidate/integration/$name.init" "/etc/init.d/$name"
   chmod 755 "/etc/init.d/$name"
   "/etc/init.d/$name" enable
 done
 stage=addresses
 for i in $(seq 1 20); do
   if ip -4 addr show br-lan | grep -q '192.168.1.1/24' && ip -4 addr show br-subscriber | grep -q '10.77.30.1/24'; then break; fi
   sleep 1
 done
 ip -4 addr show br-lan | grep -q '192.168.1.1/24'
 ip -4 addr show br-subscriber | grep -q '10.77.30.1/24'
 stage=tx-watchdog-start
 /usr/libexec/netflow-candidate/tx-watchdog boot-guard
 nft list table inet nf_tx_guard >/dev/null
 nft list table bridge nf_tx_guard_l2 >/dev/null
 /etc/init.d/netflow-tx-watchdog start
 wait_tx
 # Keep the existing idle respawn regression.
 old_tx="$(pidof tx-watchdog)"
 kill -KILL "$old_tx"
 for i in $(seq 1 20); do
   new_tx="$(pidof tx-watchdog || :)"
   [ -n "$new_tx" ] && [ "$new_tx" != "$old_tx" ] && break
   sleep 1
 done
 wait_tx
 [ "$(pidof tx-watchdog)" != "$old_tx" ]
 echo 'PASS: actual procd respawned independent recovery watchdog'
 stage=tx-watchdog-pending-respawn
 prepare_pending
 old_tx="$(pidof tx-watchdog)"
 kill -KILL "$old_tx"
 for i in $(seq 1 20); do
   new_tx="$(pidof tx-watchdog || :)"
   [ -n "$new_tx" ] && [ "$new_tx" != "$old_tx" ] && break
   sleep 1
 done
 assert_restored
 [ "$(pidof tx-watchdog)" != "$old_tx" ]
 echo 'PASS: actual procd respawn recovered unconfirmed five-file transaction'
 stage=web-start-init
 /etc/init.d/netflow-web start
 stage=web-start-readiness
 wait_web
 stage=web-start-pid
 old="$web_ready_pids"
 stage=web-restart
 /etc/init.d/netflow-web restart
 for i in $(seq 1 20); do
  if current=$(web_pids) && web_replaced "$old" "$current"; then break; fi
  sleep 1
 done
 wait_web
 web_replaced "$old" "$web_ready_pids"
 /etc/init.d/firewall restart
 nft list set inet fw4 nf_alive >/dev/null
 wait_web
 /usr/libexec/netflow-candidate/provision --fingerprint > /root/netflow-fingerprint
 echo 'PASS: guest native procd web service start/restart and fw4 reload'
elif [ "$1" = prepare-reboot ]; then
 stage=prepare-reboot
 # Stop only the guest watchdog; its enabled boot registration stays intact.
 /etc/init.d/netflow-tx-watchdog stop
 [ -z "$(pidof tx-watchdog || :)" ]
 prepare_pending owned
 cp /root/boot-guard-probe.init /etc/init.d/netflow-boot-probe
 chmod 755 /etc/init.d/netflow-boot-probe
 /etc/init.d/netflow-boot-probe enable
 sync
 [ -s /etc/netflow/uci-journal/live.pending ]
 echo 'PASS: real unconfirmed session-owned transaction durably present before reboot'
elif [ "$1" = reboot-check ]; then
 stage=early-guard-proof
 [ "$(cat /tmp/netflow-early-guard-proof 2>/dev/null)" = guarded-pending ]
 echo 'PASS: early boot installed both transaction guard tables while journal pending'
 stage=reboot-rollback
 assert_restored
 echo 'PASS: actual reboot restored exact five-file baseline and cleared guard only after recovery'
 stage=reboot-web-procd
 wait_web
 stage=reboot-provision-ready
 /usr/libexec/netflow-candidate/provision --ready
 stage=reboot-fingerprint-read
 /usr/libexec/netflow-candidate/provision --fingerprint > /tmp/netflow-fingerprint
 stage=reboot-fingerprint-compare
 cmp -s /root/netflow-fingerprint /tmp/netflow-fingerprint
 stage=reboot-firewall-set
 nft list set inet fw4 nf_alive >/dev/null
 echo 'PASS: guest full reboot restored procd web listeners and preserved identity'
 # Guest-only measurements: ext4 root in a 512 MiB x86 VM, not target UBI.
 echo 'MEASURE: x86 QEMU guest memory KiB'
 awk '/^(MemTotal|MemAvailable|MemFree):/ {print}' /proc/meminfo
 echo 'MEASURE: x86 QEMU ext4 root filesystem KiB (not target overlay)'
 df -k /
 echo 'MEASURE: x86 QEMU CPU idle and total ticks over 2 seconds'
 awk '/^cpu / {t=0; for(i=2;i<=9;i++)t+=$i; print t,$5+$6; exit}' /proc/stat
 sleep 2
 awk '/^cpu / {t=0; for(i=2;i<=9;i++)t+=$i; print t,$5+$6; exit}' /proc/stat
else exit 1
fi
