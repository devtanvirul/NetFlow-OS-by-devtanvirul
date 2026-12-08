# Fresh-install onboarding check only; never changes bridge or wireless configuration.
nf_wired_onboarding() {
    [ "$#" = 1 ] || return 1
    local root="$1" member name count=0
    [ -d "$root/br-lan/brif" ] || return 1
    for member in "$root/br-lan/brif/"*; do
        [ -e "$member" ] || return 1
        name="${member##*/}"
        case "$name" in lan3|lan4) count=$((count+1));; *) return 1;; esac
    done
    [ "$count" = 2 ]
}
