#!/bin/sh
# Host fixture only: no actual UCI, router or firewall calls.
set -eu
cd "$(dirname "$0")/.."
. integration/openwrt/netflow-preflight.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -R integration/openwrt/fw4 "$tmp/installed"
cat > "$tmp/uci" <<'EOF'
#!/bin/sh
[ "$#" = 3 ] && [ "$1" = -q ] && [ "$2" = get ] || exit 1
case "$3" in
    'firewall.@defaults[0].flow_offloading') printf '%s' "$FLOW";;
    'firewall.@defaults[0].flow_offloading_hw') printf '%s' "$HW";;
    'firewall.@defaults[0].auto_includes') printf '%s' "$INCLUDE";;
    *) exit 1;;
esac
EOF
chmod 700 "$tmp/uci"
export FLOW=0 HW=0 INCLUDE=1
check(){ nf_preflight "$tmp/uci" "$tmp/installed" integration/openwrt/fw4; }
reject(){ if check; then echo 'FAIL: preflight accepted unsafe fixture'; exit 1; fi; }
check
FLOW=1; reject; FLOW=0
HW=1; reject; HW=0
INCLUDE=0; reject; INCLUDE=1
FLOW=''; reject; FLOW=0
p="$tmp/installed/chain-pre/input/90-netflow.nft"
rm "$p"; reject
ln -s "$(pwd)/integration/openwrt/fw4/chain-pre/input/90-netflow.nft" "$p"; reject
rm "$p"; cp integration/openwrt/fw4/chain-pre/input/90-netflow.nft "$p"; check
printf '# changed\n' >> "$p"; reject
echo 'PASS: release preflight rejects offloading, disabled/missing settings, absent/modified/symlinked includes'

# Stub only the upstream version command; verify exact configuration matching.
cat > "$tmp/opennds" <<'EOF'
#!/bin/sh
[ "$1" = -v ] || exit 1
printf 'This is openNDS version %s\n' "$NDS_VERSION"
EOF
chmod 700 "$tmp/opennds"
export NDS_VERSION=11.2.0
cp integration/openwrt/opennds-netflow.config "$tmp/staged"
sed -e "s/option enabled '0'/option enabled '1'/" -e "s/option auto_run '0'/option auto_run '1'/" "$tmp/staged" > "$tmp/active"
ndscheck(){ nf_nds_preflight "$tmp/opennds" "$tmp/staged" "$tmp/active"; }
ndscheck
NDS_VERSION=10.3.1; if ndscheck; then exit 1; fi
NDS_VERSION=11.2.0
printf "    option flow_offloading_enable '1'\n" >> "$tmp/active"
if ndscheck; then exit 1; fi
echo 'PASS: orchestration rejects legacy daemon and mismatched active configuration'

# Deterministic bounded readiness fixture: fail, pass, fail, pass x3.
# No real service calls or sleeps in this host test.
cat > "$tmp/ready-runtime" <<'EOF'
#!/bin/sh
[ "$#" = 1 ] && [ "$1" = --nds-ready ] || exit 1
n=$(cat "$READY_COUNT")
n=$((n+1)); printf '%s' "$n" > "$READY_COUNT"
case "$READY_MODE:$n" in stable:2|stable:4|stable:5|stable:6) exit 0;; *) exit 1;; esac
EOF
cat > "$tmp/ready-nft" <<'EOF'
#!/bin/sh
[ "$*" = "list table inet nds_filter" ] && [ "$TABLE_READY" = 1 ]
EOF
chmod 700 "$tmp/ready-runtime" "$tmp/ready-nft"
(
 sleep(){ :; }
 export READY_COUNT="$tmp/count" READY_MODE=stable TABLE_READY=1
 printf 0 > "$READY_COUNT"
 nf_nds_wait "$tmp/ready-runtime" "$tmp/ready-nft"
 [ "$(cat "$READY_COUNT")" = 6 ]
 READY_MODE=fail; printf 0 > "$READY_COUNT"
 if nf_nds_wait "$tmp/ready-runtime" "$tmp/ready-nft"; then exit 1; fi
 [ "$(cat "$READY_COUNT")" = 20 ]
 READY_MODE=stable; TABLE_READY=0; printf 0 > "$READY_COUNT"
 if nf_nds_wait "$tmp/ready-runtime" "$tmp/ready-nft"; then exit 1; fi
 [ "$(cat "$READY_COUNT")" = 0 ]
)
echo 'PASS: bounded daemon readiness requires consecutive validated snapshots and actual table'
