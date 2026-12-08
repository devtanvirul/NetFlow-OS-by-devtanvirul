#!/bin/sh
# Host-only. No live router commands. Network tests require fresh namespace.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
compile() { name=$1; shift; cc -std=c99 -Os -Wall -Wextra -Werror -pedantic -Isrc "$@" -o "$tmp/$name"; }
sh -n scripts/build_openwrt.sh
sh -n scripts/fetch_opennds.sh
sh -n scripts/build_candidate_image.sh
sh -n integration/openwrt/netflow-setup-watchdog.init
python3 -m unittest discover -s tests -q
compile billing src/billing.c tests/test_billing.c; "$tmp/billing"
compile ledger src/billing.c src/ledger.c tests/test_ledger.c -lsqlite3; "$tmp/ledger"
compile network src/billing.c src/network.c src/neighbor.c tests/test_network.c -lsqlite3; "$tmp/network"
compile enforce src/billing.c src/network.c src/enforce.c tests/test_enforce.c -lsqlite3; "$tmp/enforce"
compile nds src/nds_adapter.c src/network.c src/billing.c tests/test_nds_adapter.c -lsqlite3 -ljson-c; "$tmp/nds"
compile usage src/usage.c tests/test_usage.c -lsqlite3; "$tmp/usage"
compile refresh src/billing.c src/network.c src/refresh.c src/usage.c tests/test_refresh.c -lsqlite3 -ljson-c; "$tmp/refresh"
compile config src/netconfig.c tests/test_netconfig.c; "$tmp/config"
compile supervisor src/supervisor.c tests/test_supervisor.c; "$tmp/supervisor"
compile loop src/supervisor.c src/service_loop.c tests/test_service_loop.c; "$tmp/loop"
compile nft-fixture tests/nft_fixture.c
compile labexec "-DNF_NFT_PATH=\"$tmp/nft-fixture\"" src/labexec.c tests/test_labexec.c
compile neighbor src/billing.c src/network.c src/neighbor.c tests/test_kernel_neighbor.c -lsqlite3
if command -v unshare >/dev/null && command -v ip >/dev/null && unshare -Urn true 2>/dev/null; then
    unshare -Ur "$tmp/labexec"
    unshare -Urn sh -eu -c 'ip link add br-subscriber type bridge; ip link set br-subscriber up; ip addr add 192.0.2.1/24 dev br-subscriber; ip neigh add 192.0.2.2 lladdr 02:00:00:00:00:01 nud reachable dev br-subscriber; ip neigh add 192.0.2.3 lladdr 02:00:00:00:00:02 nud stale dev br-subscriber; "$1"' sh "$tmp/neighbor"
else
    echo 'SKIP: user/network namespace or ip unavailable'
fi
sh -n integration/openwrt/netflow-reconcile.init
sh -n integration/openwrt/netflow-db.init
sh -n integration/openwrt/netflow-web.init
sh -n integration/openwrt/netflow-setup.sh
sh -n integration/openwrt/netflow-policy-run.sh
sh -n integration/openwrt/netflow-tx-guard.sh
sh tests/test_preflight.sh
sh tests/test_wired_check.sh
compile journal src/config_journal.c tests/test_config_journal.c; "$tmp/journal"
compile runtime src/runtime.c src/nds_adapter.c src/usage_buffer.c src/billing.c src/network.c src/neighbor.c src/enforce.c src/refresh.c src/usage.c src/supervisor.c src/service_loop.c -lsqlite3 -ljson-c
compile runtime-nds -DNF_NDS_ENABLED=1 src/runtime.c src/nds_adapter.c src/usage_buffer.c src/billing.c src/network.c src/neighbor.c src/enforce.c src/refresh.c src/usage.c src/supervisor.c src/service_loop.c -lsqlite3 -ljson-c
sh -n integration/openwrt/netflow-early-guard.init
echo 'PASS: runtime compiled (not executed on host)'
compile usage-buffer src/usage.c src/usage_buffer.c tests/test_usage_buffer.c -lsqlite3; "$tmp/usage-buffer"
compile multi-journal src/config_journal.c tests/test_multi_journal.c; "$tmp/multi-journal"
compile live-journal src/config_journal.c tests/test_live_journal.c; "$tmp/live-journal"
compile stage-generation src/config_journal.c tests/test_stage_generation.c -Wl,--wrap=renameat,--wrap=read; "$tmp/stage-generation"
compile stage-security tests/test_stage_security.c; "$tmp/stage-security"
compile bound-generation src/config_journal.c tests/test_bound_generation.c; "$tmp/bound-generation"
compile stage-ambiguity src/config_journal.c tests/test_stage_ambiguity.c -Wl,--wrap=renameat,--wrap=fsync; "$tmp/stage-ambiguity"
compile stage-writer tests/test_stage_writer.c; "$tmp/stage-writer"
compile stage-audit tests/test_stage_audit.c -lsqlite3; "$tmp/stage-audit"
compile stage-handoff tests/test_stage_handoff.c; "$tmp/stage-handoff"
compile stage-audit-index tests/test_stage_audit_index.c -lsqlite3; "$tmp/stage-audit-index"
compile admin-lab -DNF_NATIVE_UCI_LAB=1 src/admin_api.c src/billing.c src/auth.c src/ledger.c src/netconfig.c src/personal_inventory.c -lsqlite3 -ljson-c -lcrypto
sh -n tests/native-openwrt/run.sh
sh -n tests/native-openwrt/stage-audit-regressions.sh

compile tx-watchdog src/tx_watchdog.c src/config_journal.c -lsqlite3
compile tx-lab -DNF_NATIVE_UCI_LAB=1 src/tx_watchdog.c src/config_journal.c -lsqlite3
sh -n integration/openwrt/netflow-tx-watchdog.init
sh -n integration/openwrt/netflow-tx-early.init
sh -n tests/native-openwrt/vm-guest.sh
sh -n tests/native-openwrt/boot-guard-probe.init
sh -n tests/native-openwrt/build-stack-image.sh
sh -n tests/native-openwrt/stack-topology.init
sh -n tests/native-openwrt/stack-opennds.init
sh -n tests/native-openwrt/stack-guest.sh
python3 -m py_compile tests/native-openwrt/vm.py
