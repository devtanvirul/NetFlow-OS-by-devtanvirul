#!/bin/sh
# Release-gated candidate runner. No activation/config changes here.
# procd invokes this on every respawn; do not rely on a one-time preflight.
set -eu
root=/usr/libexec/netflow-candidate
share=/usr/share/netflow-candidate/integration
[ -f /etc/netflow/release-enabled ] && [ ! -L /etc/netflow/release-enabled ] || exit 1
"$root/reconcile" --guard
. "$share/netflow-preflight.sh"
nf_preflight /sbin/uci /usr/share/nftables.d "$share/fw4"
"$root/db-init"
"$root/provision" --ready
"$root/provision" --check-nds
nf_nds_preflight /usr/bin/opennds /etc/netflow/opennds.disabled /etc/config/opennds
"$root/reconcile-nds" --nds-capable
nf_nds_wait "$root/reconcile-nds" /usr/sbin/nft || exit 1
exec "$root/reconcile-nds" --run
