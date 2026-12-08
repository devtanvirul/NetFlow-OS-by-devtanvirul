#!/bin/sh
# Unprivileged build-host only. Experimental inert image; not for flashing.
set -eu
[ "$(uname -m)" = x86_64 ] && [ "$(id -u)" != 0 ] && [ "$#" = 4 ] || exit 1
core=$(realpath "$1"); nds=$(realpath "$2"); work=$(realpath "$3"); root=$(realpath "$4")
name=openwrt-imagebuilder-25.12.6-mediatek-filogic.Linux-x86_64.tar.zst
base=https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic
# The hosted runner observed HTTP/2 PROTOCOL_ERROR while downloading this archive.
# Use HTTP/1.1 with bounded retries for transport errors; never bypass the pin.
echo "Downloading pinned Cudy ImageBuilder (HTTPS, HTTP/1.1)"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --http1.1 --retry 2 --retry-all-errors --connect-timeout 15 --max-time 900 --retry-max-time 1800 "$base/$name" -o "$work/$name"
echo "ImageBuilder transfer finished; verifying pinned SHA256"
(cd "$work"; echo "8ce0da1e2fb3d0454ebeb1e3df5705f2145e09ffe6f00d5077c18369719daf83  $name" | sha256sum -c -)
mkdir "$work/imagebuilder"
tar --zstd -xf "$work/$name" -C "$work/imagebuilder" --strip-components=1
cd "$work/imagebuilder"
mkdir -p packages "$work/image-overlay/etc/config"
cp "$core" "$nds" packages/
# No release marker, keys or automatic openNDS activation.
cp "$root/integration/openwrt/opennds-netflow.config" "$work/image-overlay/etc/config/opennds"
profile=cudy_wr3000s-v1
make image PROFILE="$profile" PACKAGES="netflow-core-candidate opennds uhttpd uhttpd-mod-ubus firewall4 nftables-json ip-full kmod-nft-bridge" DISABLED_SERVICES="opennds uhttpd" FILES="$work/image-overlay" BIN_DIR="$work/image-output"
image=$(find "$work/image-output" -type f -name "*-$profile-squashfs-sysupgrade.bin")
manifest=$(find "$work/image-output" -type f -name "*-$profile.manifest")
[ -f "$image" ] && [ -f "$manifest" ]
core_version=$(sed -n 's/^PKG_VERSION:=//p' "$root/packaging/openwrt/Makefile")
core_release=$(sed -n 's/^PKG_RELEASE:=//p' "$root/packaging/openwrt/Makefile")
printf '%s\n' "$core_version" | grep -Eq '^[0-9]+\.[0-9]+$'
printf '%s\n' "$core_release" | grep -Eq '^[0-9]+$'
python3 "$root/scripts/firmware_report.py" "$image" "$manifest" --core-version "$core_version-r$core_release" > "$work/firmware-report.json"
cat "$work/firmware-report.json"
# Inspect the actual standard sysupgrade tar and embedded SquashFS, never execute it.
tar -xOf "$image" "sysupgrade-$profile/CONTROL" > "$work/control"
grep -Fx "BOARD=$profile" "$work/control"
tar -xOf "$image" "sysupgrade-$profile/kernel" > "$work/kernel"
[ -s "$work/kernel" ]
tar -xOf "$image" "sysupgrade-$profile/root" > "$work/root.squashfs"
unsquashfs -s "$work/root.squashfs" >/dev/null
unsquashfs -cat "$work/root.squashfs" etc/config/opennds | cmp - "$root/integration/openwrt/opennds-netflow.config"
unsquashfs -ll "$work/root.squashfs" > "$work/root-list.txt"
if grep -Eq 'squashfs-root/etc/(netflow(/|$)|rc.d/S[0-9]+(opennds|uhttpd|netflow))' "$work/root-list.txt"; then
    echo 'FAIL: unexpected activation or NetFlow identity state in image'; exit 1
fi
grep -Fq 'squashfs-root/usr/libexec/netflow-candidate/provision' "$work/root-list.txt"
grep -Eq 'squashfs-root/lib/modules/[^/]+/nft_meta_bridge\.ko(\.[a-z0-9]+)?$' "$work/root-list.txt"
echo 'PASS: sysupgrade profile, embedded SquashFS, bridge kernel module and inert rootfs checks'
if [ -n "${NF_EVIDENCE_DIR:-}" ]; then
    mkdir -m 700 "$NF_EVIDENCE_DIR"
    cp "$work/firmware-report.json" "$manifest" "$work/control" "$NF_EVIDENCE_DIR/"
    # Retain only evidence for this unqualified candidate, not a flashable artifact.
fi
echo 'PASS: experimental inert candidate image built and measured; no flash authorization'
