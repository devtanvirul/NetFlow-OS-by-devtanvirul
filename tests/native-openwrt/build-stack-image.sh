#!/bin/sh
# Separate x86 lab image, never publish or flash. Same-job SDK trust.
set -eu
[ "$(id -u)" != 0 ] && [ "$#" = 5 ] || exit 1
core=$(realpath "$1"); nds=$(realpath "$2"); work=$(realpath "$3"); root=$(realpath "$4")
out=$(realpath -m "$5")
[ ! -e "$out" ] || exit 1
name=openwrt-imagebuilder-25.12.6-x86-64.Linux-x86_64.tar.zst
base=https://downloads.openwrt.org/releases/25.12.6/targets/x86/64
. "$root/scripts/fetch_imagebuilder.sh"
fetch_cached_archive "$base/$name" "$work/$name" 2147483648 \
    a792e29bd2233cda67a0823030bfb53c0b61fbb3836b2063e88adf89730d563b bounded
(cd "$work"; echo "a792e29bd2233cda67a0823030bfb53c0b61fbb3836b2063e88adf89730d563b  $name" | sha256sum -c -)
mkdir "$work/stack-builder"
tar --zstd -xf "$work/$name" -C "$work/stack-builder" --strip-components=1
cd "$work/stack-builder"
mkdir -p packages "$work/stack-overlay/etc/config"
cp "$core" "$nds" packages/
cp "$root/integration/openwrt/opennds-netflow.config" "$work/stack-overlay/etc/config/opennds"
make image PROFILE=generic PACKAGES="netflow-core-candidate opennds uhttpd uhttpd-mod-ubus firewall4 nftables-json ip-full kmod-nft-bridge kmod-veth" DISABLED_SERVICES="opennds uhttpd" FILES="$work/stack-overlay" BIN_DIR="$work/stack-output"
img=$(find "$work/stack-output" -type f -name '*-generic-ext4-combined.img.gz')
manifest=$(find "$work/stack-output" -type f -name '*-generic.manifest')
[ -f "$img" ] && [ -f "$manifest" ]
for pkg in netflow-core-candidate opennds firewall4 uhttpd kmod-veth kmod-nft-bridge ip-full; do
 grep -Eq "^$pkg - " "$manifest" || exit 1
done
mkdir -m 700 "$out"
cp "$img" "$out/native-stack.img.gz"
sha256sum "$out/native-stack.img.gz" | cut -d ' ' -f 1 > "$out/sha256"
echo 'PASS: separate x86 native stack image built with required packages'
