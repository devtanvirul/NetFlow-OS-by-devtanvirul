#!/bin/sh
# Inert candidate transaction guard. Invoked only by a serialized coordinator.
# Independent of runtime nf_boot and fw4; management input remains reachable.
set -eu
[ "$(id -u)" = 0 ] && [ "$#" = 1 ] || exit 1
[ -f /etc/netflow/release-enabled ] && [ ! -L /etc/netflow/release-enabled ] || exit 1
case "$1" in
 close)
 /usr/sbin/nft -f - <<'NFT'
destroy table inet nf_tx_guard
add table inet nf_tx_guard
add chain inet nf_tx_guard forward { type filter hook forward priority -20; policy accept; }
add rule inet nf_tx_guard forward iifname "br-subscriber" counter drop
add rule inet nf_tx_guard forward oifname "br-subscriber" counter drop
destroy table bridge nf_tx_guard_l2
add table bridge nf_tx_guard_l2
add chain bridge nf_tx_guard_l2 forward { type filter hook forward priority -20; policy accept; }
add rule bridge nf_tx_guard_l2 forward meta ibrname "br-subscriber" counter drop
add rule bridge nf_tx_guard_l2 forward meta obrname "br-subscriber" counter drop
NFT
 ;;
 closed)
 /usr/sbin/nft list chain inet nf_tx_guard forward >/dev/null &&
 /usr/sbin/nft list chain bridge nf_tx_guard_l2 forward >/dev/null
 ;;
 open|open-release)
 # Caller must hold journal lock and prove rollback or confirmation succeeded.
 [ -d /etc/netflow/uci-journal ] && [ ! -L /etc/netflow/uci-journal ] || exit 1
 for marker in live.pending live.confirmed live.rolledback; do
  [ ! -e "/etc/netflow/uci-journal/$marker" ] && [ ! -L "/etc/netflow/uci-journal/$marker" ] || exit 1
 done
 # Normal open must never bypass an unfinished release. Dedicated release
 # path is used only by the locked installed watchdog after exact evidence.
 if [ "$1" = open-release ]; then
  [ -f /etc/netflow/uci-journal/live.release ] && [ ! -L /etc/netflow/uci-journal/live.release ] || exit 1
 else
  [ ! -e /etc/netflow/uci-journal/live.release ] && [ ! -L /etc/netflow/uci-journal/live.release ] || exit 1
 fi
 /usr/sbin/nft -f - <<'NFT'
destroy table inet nf_tx_guard
destroy table bridge nf_tx_guard_l2
NFT
 ;;
 *) exit 1 ;;
esac
