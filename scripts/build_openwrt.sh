#!/bin/sh
# Development host only. Build a candidate APK, never a firmware or deployment.
set -eu
[ "$(uname -m)" = x86_64 ] && [ "$(id -u)" != 0 ] || { echo 'Use an unprivileged x86_64 build host'; exit 1; }
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base=https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic
sdk=openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst
fetch(){ curl --fail --show-error --silent --location --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 --max-time 900 "$base/$1" -o "$work/$1"; }
# Default remains the owner-approved Cudy target. Separate x86 lab mode
# builds a disposable native guest, never a router firmware artifact.
lab=${NF_X86_NATIVE_LAB:-0}
machine='AArch64'
interp='ld-musl-aarch64.so.1'
case "$lab" in
0)
 fetch profiles.json
 fetch sha256sums
 python3 "$root/scripts/openwrt_stage.py" verify "$work/profiles.json" "$work/sha256sums" > "$work/verified.sums"
 # Freeze official metadata observed in the first SDK CI.
 grep -Fqx "1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e  $sdk" "$work/verified.sums"
 grep -Fqx '81a4c12e02d5e81ac9b14d8b7c82ad2a0dcce60af6176049946bad912e478011  openwrt-25.12.6-mediatek-filogic-cudy_wr3000s-v1-squashfs-sysupgrade.bin' "$work/verified.sums"
 ;;
1)
 [ "${NF_BUILD_IMAGE:-0}" = 0 ] && [ -n "${NF_X86_IMAGE_DIR:-}" ] && [ ! -e "$NF_X86_IMAGE_DIR" ] || exit 1
 base=https://downloads.openwrt.org/releases/25.12.6/targets/x86/64
 sdk=openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64.tar.zst
 machine='Advanced Micro Devices X86-64'
 interp='ld-musl-x86_64.so.1'
 printf '%s  %s\n' '1864152619092e781fa36a401960c8e9ae42d6a364c44ee5f0b197ca5f3c0fcc' "$sdk" > "$work/verified.sums"
 ;;
*) exit 1;;
esac
cat "$work/verified.sums"
# Acquire and verify the large target archive before expensive SDK compilation.
if [ "$lab" = 0 ] && [ "${NF_BUILD_IMAGE:-0}" = 1 ]; then
    . "$root/scripts/fetch_imagebuilder.sh"
    fetch_cudy_imagebuilder "$work"
fi
# Both SDK targets use the same pinned, bounded HTTPS resume policy.
. "$root/scripts/fetch_imagebuilder.sh"
sdk_digest=$(head -n 1 "$work/verified.sums" | cut -d ' ' -f 1)
fetch_cached_archive "$base/$sdk" "$work/$sdk" 2147483648 "$sdk_digest" bounded
(cd "$work"; head -n 1 verified.sums | sha256sum -c -; mkdir sdk; tar --zstd -xf "$sdk" -C sdk --strip-components=1)
cd "$work/sdk"
# The SDK supplies release feed references. Refuse moving branches for the
# base and packages feeds; never silently substitute a snapshot.
python3 "$root/scripts/openwrt_stage.py" feeds feeds.conf.default > feeds.conf
cat feeds.conf
./scripts/feeds update base packages
./scripts/feeds install libsqlite3 libjson-c libopenssl libmicrohttpd-no-ssl
for feed in base packages; do git -C "feeds/$feed" rev-parse HEAD; done
# Use the upstream 11.2.0 recipe from the exact verified commit, not the old routing feed.
sh "$root/scripts/fetch_opennds.sh" "$work/opennds-src"
source_dl=${NF_DL_CACHE:+$NF_DL_CACHE/dl}
source_dl=${source_dl:-$PWD/dl}
mkdir -p package/opennds "$source_dl"
[ ! -L "$source_dl" ] || exit 1
# Reject non-regular cached entries; source checksums are enforced by the
# pinned SDK download rules. Always regenerate openNDS from the pinned commit.
if find "$source_dl" -mindepth 1 -maxdepth 1 ! -type f -print | grep -q .; then
    echo 'FAIL: unexpected non-regular source cache entry'; exit 1
fi
git -C "$work/opennds-src" archive --format=tar --prefix=openNDS-11.2.0/ HEAD > "$work/opennds.tar"
gzip -n -c "$work/opennds.tar" > "$work/opennds-11.2.0.tar.gz"
mv -f "$work/opennds-11.2.0.tar.gz" "$source_dl/opennds-11.2.0.tar.gz"
hash=$(sha256sum "$source_dl/opennds-11.2.0.tar.gz" | cut -d ' ' -f 1)
sed "s/^PKG_HASH:=.*/PKG_HASH:=$hash/" "$work/opennds-src/linux_openwrt/opennds/Makefile" > package/opennds/Makefile
grep -Fx 'PKG_VERSION:=11.2.0' package/opennds/Makefile
grep -Fx 'PKG_RELEASE:=1' package/opennds/Makefile
sha256sum "$source_dl/opennds-11.2.0.tar.gz"
python3 "$root/scripts/openwrt_stage.py" stage "$root" package/netflow-core-candidate
# SDK defaults select every package and delete build directories after compile.
# Retain ABI config, deselect broad package defaults, preserve ELF for inspection.
python3 "$root/scripts/openwrt_stage.py" config .config --opennds > .config.netflow
mv .config.netflow .config
make defconfig DL_DIR="$source_dl"
grep -qx 'CONFIG_PACKAGE_netflow-core-candidate=m' .config
grep -qx 'CONFIG_PACKAGE_opennds=m' .config
for key in ALL ALL_NONSHARED ALL_KMODS AUTOREMOVE; do
    grep -qx "# CONFIG_$key is not set" .config
done
grep -E '^CONFIG_PACKAGE_.*=[ym]$' .config
core_version=$(sed -n 's/^PKG_VERSION:=//p' package/netflow-core-candidate/Makefile)
printf '%s\n' "$core_version" | grep -Eq '^[0-9]+\.[0-9]+$'
# Separate source acquisition from compilation. The SDK's pinned recipes
# validate existing/downloaded files and retry their upstream source mirrors.
download_ok=0
for attempt in 1 2 3; do
    echo "SOURCE DOWNLOAD attempt $attempt/3: make -j2 download V=s"
    if make -j2 download V=s DL_DIR="$source_dl"; then download_ok=1; break; fi
    sleep 10
done
[ "$download_ok" = 1 ] || { echo 'FAIL: source download exhausted'; exit 1; }
# Record independent hashes of actual source files and re-read them before compile.
(cd "$source_dl"; find . -maxdepth 1 -type f -print0 | sort -z | xargs -0 -r sha256sum) > "$work/source-sha256.txt"
test -s "$work/source-sha256.txt"
(cd "$source_dl"; sha256sum -c "$work/source-sha256.txt")
if [ -n "${NF_SOURCE_EVIDENCE_DIR:-}" ]; then
    mkdir -p "$NF_SOURCE_EVIDENCE_DIR"
    cp "$work/source-sha256.txt" "$NF_SOURCE_EVIDENCE_DIR/"
fi
echo 'PASS: SDK source download and local source SHA256 verification'
make -j2 package/netflow-core-candidate/compile V=s DL_DIR="$source_dl"
for bin in reconcile reconcile-nds admin-api portal-api bootstrap db-init provision setup-watchdog tx-watchdog; do
    elf=$(find build_dir -type f -path "*/netflow-core-candidate-$core_version/out/$bin" -print)
    [ -n "$elf" ] && [ -f "$elf" ]
    readelf -h "$elf" | grep -E "Machine:.*$machine"
    readelf -l "$elf" | grep -F "$interp"
    size "$elf"
    if [ "$bin" = admin-api ]; then
        if strings "$elf" | grep -Eq '/setup/lab-(confirm|apply)'; then
            echo 'FAIL: lab-only confirmation endpoint present in candidate'; exit 1
        fi
    fi
done
apk=$(find bin -type f -name 'netflow-core-candidate-*.apk' -print)
[ -n "$apk" ] && [ -f "$apk" ]
sha256sum "$apk"
wc -c "$apk"
echo "PASS: release SDK candidate APK built; $machine musl ELF verified; not a deployable firmware"
# Separate upstream package, not bundled or installed by the inert core.
make -j2 package/opennds/compile V=s DL_DIR="$source_dl"
for bin in opennds ndsctl; do
    elf=$(find build_dir -type f -path "*/openNDS-11.2.0/$bin" -print)
    [ -n "$elf" ] && [ -f "$elf" ]
    readelf -h "$elf" | grep -E "Machine:.*$machine"
    readelf -l "$elf" | grep -F "$interp"
    size "$elf"
done
ndsapk=$(find bin -type f -name 'opennds-11.2.0-r1.apk' -print)
[ -n "$ndsapk" ] && [ -f "$ndsapk" ]
sha256sum "$ndsapk"
wc -c "$ndsapk"
echo "PASS: pinned upstream openNDS $machine package built (not installed)"
# Validate locally built APK signatures using only the public key generated by
# this isolated SDK. This is build integrity, not a trusted release signature.
mkdir -m 700 "$work/apk-verify-keys" "$work/apk-empty-keys"
# SDK mkpkg emits unsigned local APKv3 packages. The untrusted input
# permission is limited to signing these two just-built files, never verify
# or install. The ephemeral private key stays in the disposable SDK.
test -s private-key.pem && test -s public-key.pem
cp public-key.pem "$work/apk-verify-keys/sdk-public.pem"
# Use a fresh process per APK: the previous multi-input invocation signed
# the first package only in this SDK. Verify each immediately, fail closed.
for package in "$apk" "$ndsapk"; do
    staging_dir/host/bin/apk --allow-untrusted adbsign --sign-key "$PWD/private-key.pem" "$package"
    staging_dir/host/bin/apk --keys-dir "$work/apk-verify-keys" verify "$package"
    if staging_dir/host/bin/apk --keys-dir "$work/apk-empty-keys" verify "$package"; then
        echo 'FAIL: candidate signature accepted without trust key'; exit 1
    fi
    sha256sum "$package"
    wc -c "$package"
done
echo 'PASS: both locally built APK signatures verified with isolated SDK public key; empty trust rejected'

# Optional experimental image build in the same isolated SDK CI job.
if [ "${NF_BUILD_IMAGE:-0}" = 1 ]; then
    sh "$root/scripts/build_candidate_image.sh" "$apk" "$ndsapk" "$work" "$root"
fi

if [ "$lab" = 1 ]; then
 sh "$root/tests/native-openwrt/build-stack-image.sh" "$apk" "$ndsapk" "$work" "$root" "$NF_X86_IMAGE_DIR"
fi
