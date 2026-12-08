#!/bin/sh
# Build host only. Cache only independently SHA256-verified public archives.
set -eu
[ "$#" = 2 ] && [ -n "$2" ] || exit 1
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
. "$root/scripts/fetch_imagebuilder.sh"
case "$1" in
 arm-imagebuilder)
    name='openwrt-imagebuilder-25.12.6-mediatek-filogic.Linux-x86_64.tar.zst'
    target='mediatek/filogic'
    digest='8ce0da1e2fb3d0454ebeb1e3df5705f2145e09ffe6f00d5077c18369719daf83'
    bound=577457793; mode=exact;;
 arm-sdk)
    name='openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst'
    target='mediatek/filogic'
    digest='1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e'
    bound=2147483648; mode=bounded;;
 x86-sdk)
    name='openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64.tar.zst'
    target='x86/64'
    digest='1864152619092e781fa36a401960c8e9ae42d6a364c44ee5f0b197ca5f3c0fcc'
    bound=2147483648; mode=bounded;;
 x86-imagebuilder)
    name='openwrt-imagebuilder-25.12.6-x86-64.Linux-x86_64.tar.zst'
    target='x86/64'
    digest='a792e29bd2233cda67a0823030bfb53c0b61fbb3836b2063e88adf89730d563b'
    bound=2147483648; mode=bounded;;
 *) exit 1;;
esac
umask 077
mkdir -p "$2"
[ -d "$2" ] && [ ! -L "$2" ] || exit 1
fetch_pinned_archive "https://downloads.openwrt.org/releases/25.12.6/targets/$target/$name" "$2/$name" "$bound" "$digest" "$mode"
verify_pinned_archive "$2/$name" "$bound" "$digest" "$mode"
echo 'PASS: public pinned archive ready for cache'
