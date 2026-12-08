#!/bin/sh
# Host/SDK package staging only. No services, live paths or credentials.
set -eu
[ "$#" = 3 ] || exit 1
ui=$1
out=$2
dest=$3
[ ! -e "$dest" ] && [ ! -L "$dest" ] || exit 1
mkdir -p "$dest"
for site in admin portal; do
    if [ "$site" = admin ]; then source=accounting; bin=admin-api; else source=portal; bin=portal-api; fi
    root="$dest/$site"
    mkdir -m 755 "$root" "$root/cgi-bin"
    # uhttpd's native MIME table recognizes .js, not .mjs. Keep ESM source
    # and Node tests unchanged; package the same bytes with supported suffix.
    sed 's/src="app\.mjs"/src="app.js"/g' "$ui/$source/index.html" > "$root/index.html"
    grep -Fq 'type="module" src="app.js"' "$root/index.html"
    chmod 644 "$root/index.html"
    install -m 644 "$ui/$source/style.css" "$root/style.css"
    install -m 644 "$ui/$source/app.mjs" "$root/app.js"
    install -m 755 "$out/$bin" "$root/cgi-bin/netflow-$site"
    if [ "$site" = admin ]; then
        sed 's/src="setup\.mjs"/src="setup.js"/g' "$ui/accounting/setup.html" > "$root/setup.html"
        chmod 644 "$root/setup.html"
        install -m 644 "$ui/accounting/setup.mjs" "$root/setup.js"
    fi
done
