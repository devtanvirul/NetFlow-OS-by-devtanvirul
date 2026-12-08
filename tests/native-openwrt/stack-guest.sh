#!/bin/sh
# Native musl combined lab; only inside the disposable NIC-less QEMU guest.
set -eu
stage=guard
trap 'rc=$?; [ "$rc" = 0 ] || echo "FAIL: integrated guest stage $stage"' EXIT
[ "$(uname -m)" = x86_64 ] && [ -f /root/.netflow-native-stack-fixture ] && [ "$(readlink /proc/1/exe)" = /sbin/procd ] || exit 1
{ grep -q hypervisor /proc/cpuinfo || grep -Eiq 'QEMU|Standard PC' /sys/class/dmi/id/product_name 2>/dev/null; } || exit 1
root=/usr/libexec/netflow-candidate
share=/usr/share/netflow-candidate/integration
guard="$share/netflow-tx-guard.sh"
running(){ ubus call service list "{\"name\":\"$1\"}" | grep -q '"running": true'; }
nft_table_absent(){
 nf_tables=$(nft list tables) || return 1
 nf_rc=0
 printf '%s\n' "$nf_tables" | grep -Fxq "table $1 $2" || nf_rc=$?
 [ "$nf_rc" = 1 ]
}
wait_stack(){
 for i in $(seq 1 60); do
  if running opennds && running netflow-reconcile &&
     [ "$(ubus call service list '{"name":"netflow-web"}' | grep -c '"running": true')" = 2 ] &&
     nft list table inet nds_filter >/dev/null 2>&1 &&
     nft list set inet fw4 nf_alive >/dev/null 2>&1 &&
     nft_table_absent inet nf_boot &&
     "$root/reconcile-nds" --nds-ready; then return 0; fi
  sleep 1
 done
 # Bounded, fixed labels only. Never dump configuration, token, client JSON,
 # raw logread, credentials or command output. Preserve the failing result.
 stack_diagnostics
 return 1
}
stack_diagnostics(){
 echo 'DIAG: integrated readiness predicates after deadline'
 diag(){ if "$@" >/dev/null 2>&1; then echo "DIAG: $label=pass"; else echo "DIAG: $label=fail"; fi; }
 label=opennds_procd; diag running opennds
 label=reconcile_procd; diag running netflow-reconcile
 label=web_two_listeners; diag web_ready
 label=nds_table; diag nft list table inet nds_filter
 label=fw4_gate; diag nft list set inet fw4 nf_alive
 label=boot_guard_absent; diag nft_table_absent inet nf_boot
 label=boot_l2_guard_absent; diag nft_table_absent bridge nf_boot_l2
 label=nds_control; diag "$root/reconcile-nds" --nds-ready
 label=identity; diag "$root/provision" --ready
 label=nds_provision; diag "$root/provision" --check-nds
 label=firewall_preflight; diag preflight_firewall
 label=nds_config_preflight; diag preflight_nds
}
web_ready(){ [ "$(ubus call service list '{"name":"netflow-web"}' | grep -c '"running": true')" = 2 ]; }
preflight_firewall(){ ( . "$share/netflow-preflight.sh"; nf_preflight /sbin/uci /usr/share/nftables.d "$share/fw4" ); }
preflight_nds(){ ( . "$share/netflow-preflight.sh"; nf_nds_preflight /usr/bin/opennds /etc/netflow/opennds.disabled /etc/config/opennds ); }
wait_stopped(){
 for i in $(seq 1 45); do
  if ! pidof opennds >/dev/null && nft_table_absent inet nds_filter; then return 0; fi
  sleep 1
 done
 return 1
}
wait_heartbeat(){
 for i in $(seq 1 30); do
  rc=0
  state=$(/usr/lib/opennds/libopennds.sh check_heartbeat 2>/dev/null) || rc=$?
  if [ "$rc" = 1 ]; then
   case "$state" in 'No heartbeat found'|'Time since last heartbeat is '*) return 0;; esac
  fi
  sleep 1
 done
 return 1
}
if [ "$1" = setup ]; then
 stage=setup-native
 [ "$(/usr/bin/opennds -v)" = 'This is openNDS version 11.2.0' ]
 [ -x /usr/bin/ndscfg ]
 /etc/init.d/opennds disable
 # The existing stock-web/transaction tests already ran on this image.
 # Add an isolated internal WAN and a subscriber bridge port; never a NIC.
 # Use the existing anonymous br-subscriber device rather than duplicate it.
 section=
 for s in $(uci show network | sed -n "s/^network\.\([^=]*\)\.name='br-subscriber'$/\1/p"); do section=$s; done
 [ -n "$section" ]
 uci add_list "network.$section.ports=nf-subport"
 uci set network.wan=interface
 uci set network.wan.device=wan
 uci set network.wan.proto=static
 uci set network.wan.ipaddr=198.51.100.1
 uci set network.wan.netmask=255.255.255.0
 uci set network.wan.gateway=198.51.100.2
 uci commit network
 uci set dhcp.subscriber=dhcp
 uci set dhcp.subscriber.interface=subscriber
 uci set dhcp.subscriber.start=2
 uci set dhcp.subscriber.limit=20
 uci set dhcp.subscriber.leasetime=1h
 uci commit dhcp
 umask 077
 sed -e "s/option enabled '0'/option enabled '1'/" -e "s/option auto_run '0'/option auto_run '1'/" /etc/netflow/opennds.disabled > /etc/config/opennds
 chmod 600 /etc/config/opennds
 for n in netflow-early-guard netflow-reconcile; do
  cp "$share/$n.init" "/etc/init.d/$n"
  chmod 755 "/etc/init.d/$n"
  "/etc/init.d/$n" enable
 done
 for n in stack-topology stack-opennds; do
  cp "/root/$n.init" "/etc/init.d/$n"
  chmod 755 "/etc/init.d/$n"
  "/etc/init.d/$n" enable
 done
 stage=initial-stack
 stage=initial-guard
 "$root/reconcile" --guard
 stage=initial-topology
 /etc/init.d/stack-topology start
 stage=initial-network
 /etc/init.d/network restart
 stage=initial-dhcp
 /etc/init.d/dnsmasq restart
 stage=initial-fw4
 /etc/init.d/firewall restart
 stage=initial-opennds
 /etc/init.d/stack-opennds start
 stage=initial-policy
 /etc/init.d/netflow-reconcile start
 stage=initial-web
 /etc/init.d/netflow-web restart
 stage=initial-readiness
 wait_stack
 echo 'PASS: actual native openNDS, fw4, policy and two uhttpd listeners started under procd'
 sync
elif [ "$1" = check ]; then
 stage=integrated-boot
 wait_stack
 echo 'PASS: actual native openNDS, fw4, policy and two uhttpd listeners restored after reboot'
 old=$(pidof opennds)
 stage=integrated-restart
 sh "$guard" close
 /etc/init.d/netflow-reconcile stop
 "$root/reconcile" --guard
 /etc/init.d/opennds stop
 wait_stopped
 if "$root/reconcile-nds" --nds-ready; then exit 1; fi
 wait_heartbeat
 /etc/init.d/stack-opennds start
 /etc/init.d/netflow-reconcile start
 /etc/init.d/netflow-web restart
 wait_stack
 [ "$old" != "$(pidof opennds)" ]
 sh "$guard" open
 echo 'PASS: guarded actual native daemon and web/policy restart'
 echo 'MEASURE: integrated native x86 guest memory KiB'
 awk '/^(MemTotal|MemAvailable|MemFree):/ {print}' /proc/meminfo
 echo 'MEASURE: integrated native x86 guest ext4 KiB'
 df -k /
else exit 1
fi
