# Build-host download helpers only. Never installed into firmware.
# All final files require pinned SHA256. ImageBuilder also requires exact size.
# SDK size is not pinned; use a conservative maximum and verify the full digest.
verify_pinned_archive() (
    [ -f "$1" ] && [ ! -L "$1" ] &&
    size=$(wc -c < "$1") && [ "$size" -gt 0 ] &&
    { [ "${4:-exact}" = bounded ] && [ "$size" -le "$2" ] || [ "$size" -eq "$2" ]; } &&
    printf '%s  %s\n' "$3" "$1" | sha256sum -c -
)
fetch_pinned_archive() (
    url=$1
    archive=$2
    expected=$3
    digest=$4
    mode=${5:-exact}
    case "$mode" in exact|bounded) ;; *) exit 1;; esac
    partial=$archive.part
    if [ -e "$archive" ] || [ -L "$archive" ]; then
        verify_pinned_archive "$archive" "$expected" "$digest" "$mode"
        exit $?
    fi
    [ ! -L "$partial" ] || exit 1
    if [ ! -e "$partial" ]; then
        (umask 077; set -C; : > "$partial") || exit 1
    fi
    [ -f "$partial" ] || exit 1
    stalled=0
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        before=$(wc -c < "$partial") || exit 1
        [ "$before" -le "$expected" ] || exit 1
        if [ "$before" -eq "$expected" ]; then
            verify_pinned_archive "$partial" "$expected" "$digest" "$mode" || exit 1
            mv "$partial" "$archive" || exit 1
            exit 0
        fi
        printf 'Pinned archive attempt %s/10; resume offset %s bytes\n' "$attempt" "$before"
        rc=0
        # Do not use curl --retry: its retry handling can discard received data.
        curl --disable --fail --silent --show-error --location --proto '=https' \
            --proto-redir '=https' --http1.1 --connect-timeout 15 --max-time 900 \
            --max-filesize "$expected" --continue-at - --output "$partial" "$url" || rc=$?
        after=$(wc -c < "$partial") || exit 1
        [ "$after" -ge "$before" ] && [ "$after" -le "$expected" ] || exit 1
        if [ "$after" -eq "$expected" ] || { [ "$mode" = bounded ] && [ "$rc" -eq 0 ]; }; then
            verify_pinned_archive "$partial" "$expected" "$digest" "$mode" || exit 1
            mv "$partial" "$archive" || exit 1
            exit 0
        fi
        # Only bounded transport failures may continue. Unsupported range,
        # HTTP errors, TLS verification failures and short successful responses fail closed.
        if [ "$after" -gt "$before" ]; then stalled=0; else stalled=$((stalled+1)); fi
        case "$rc" in
            6|7|18|28|52|55|56|92)
                if [ "$mode" = bounded ] && [ "$after" -gt "$before" ] &&
                    verify_pinned_archive "$partial" "$expected" "$digest" "$mode" >/dev/null 2>&1; then
                    mv "$partial" "$archive" || exit 1
                    exit 0
                fi;;
            *) echo 'FAIL: pinned archive incomplete or resume rejected' >&2; exit 1 ;;
        esac
        [ "$stalled" -lt 5 ] || { echo 'FAIL: pinned archive stalled five times' >&2; exit 1; }
    done
    echo 'FAIL: pinned archive retry budget exhausted' >&2
    exit 1
)
# Cache inputs are public upstream archives only. Reverify before each use.
# A configured cache is mandatory for that build; never silently accept corruption.
stage_pinned_archive() (
    if [ -z "${NF_ARCHIVE_CACHE_DIR:-}" ] || [ -e "$2" ] || [ -L "$2" ]; then
        fetch_pinned_archive "$@"
        exit $?
    fi
    [ -d "$NF_ARCHIVE_CACHE_DIR" ] && [ ! -L "$NF_ARCHIVE_CACHE_DIR" ] || exit 1
    cached="$NF_ARCHIVE_CACHE_DIR/${2##*/}"
    verify_pinned_archive "$cached" "$3" "$4" "${5:-exact}" || {
        echo 'FAIL: missing or invalid pinned cache archive' >&2; exit 1;
    }
    # Work directory is private and disposable; no cached data is executed here.
    (umask 077; set -C; cat "$cached" > "$2") || exit 1
    verify_pinned_archive "$2" "$3" "$4" "${5:-exact}"
)
fetch_cudy_imagebuilder() (
    name=openwrt-imagebuilder-25.12.6-mediatek-filogic.Linux-x86_64.tar.zst
    base=https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic
    stage_pinned_archive "$base/$name" "$1/$name" 577457793 \
        8ce0da1e2fb3d0454ebeb1e3df5705f2145e09ffe6f00d5077c18369719daf83
)
