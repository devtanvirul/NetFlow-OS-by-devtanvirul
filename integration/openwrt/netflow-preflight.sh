# Candidate library, sourced only by the release-gated procd template.
# No config changes. Explicit defaults required; missing/ambiguous values fail.
nf_preflight() {
    [ "$#" = 3 ] || return 1
    local uci="$1" installed="$2" expected="$3" path
    [ "$("$uci" -q get 'firewall.@defaults[0].flow_offloading')" = 0 ] || return 1
    [ "$("$uci" -q get 'firewall.@defaults[0].flow_offloading_hw')" = 0 ] || return 1
    [ "$("$uci" -q get 'firewall.@defaults[0].auto_includes')" = 1 ] || return 1
    for path in table-pre/90-netflow.nft chain-pre/forward/90-netflow.nft chain-pre/input/90-netflow.nft; do
        [ -f "$installed/$path" ] && [ ! -L "$installed/$path" ] &&
            cmp -s "$installed/$path" "$expected/$path" || return 1
    done
}

# Require the exact pinned binary and exact enabled copy of the provisioned
# private template. No credentials printed; never modify /etc/config here.
nf_nds_preflight() {
    [ "$#" = 3 ] || return 1
    local bin="$1" staged="$2" active="$3"
    [ -x "$bin" ] && [ -f "$staged" ] && [ ! -L "$staged" ] &&
        [ -f "$active" ] && [ ! -L "$active" ] || return 1
    [ "$("$bin" -v)" = 'This is openNDS version 11.2.0' ] || return 1
    grep -Fq "config opennds 'setup'" "$staged" || return 1
    grep -Fq "option enabled '0'" "$staged" || return 1
    grep -Fq "option auto_run '0'" "$staged" || return 1
    grep -Fq "option flow_offloading_enable '0'" "$staged" || return 1
    sed -e "s/option enabled '0'/option enabled '1'/" -e "s/option auto_run '0'/option auto_run '1'/" "$staged" | cmp -s - "$active"
}

# Guard must already be closed by the caller. Three consecutive exact control
# snapshots plus the actual daemon table, bounded per probe by native executor.
# No config changes, fake ready state, or guard removal here.
nf_nds_wait() {
    [ "$#" = 2 ] || return 1
    local runtime="$1" nft="$2" count=0 attempt=0
    while [ "$attempt" -lt 20 ]; do
        attempt=$((attempt+1))
        if "$nft" list table inet nds_filter >/dev/null 2>&1 && "$runtime" --nds-ready; then
            count=$((count+1))
            [ "$count" -lt 3 ] || return 0
        else
            count=0
        fi
        sleep 1
    done
    return 1
}
