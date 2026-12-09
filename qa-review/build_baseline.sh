#!/bin/bash
set -euo pipefail
umask 077
test "$#" = 1
test "$(id -u)" != 0
root=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive="$root/openwrt-imagebuilder-25.12.6-x86-64.Linux-x86_64.tar.zst"
echo "a792e29bd2233cda67a0823030bfb53c0b61fbb3836b2063e88adf89730d563b  $archive" | sha256sum -c - >/dev/null
mkdir "$work/builder"
tar --zstd -xf "$archive" -C "$work/builder" --strip-components=1
cd "$work/builder"
# No SDK, local APK, overlay or service overrides.
if ! make image PROFILE=generic BIN_DIR="$work/output" >"$work/build.log" 2>&1; then
  echo 'FAIL ImageBuilder default profile generation'
  exit 1
fi
mapfile -t images < <(find "$work/output" -type f -name '*-generic-ext4-combined.img.gz')
test "${#images[@]}" = 1
mapfile -t manifests < <(find "$work/output" -type f -name '*-generic.manifest')
test "${#manifests[@]}" = 1
if grep -Eq '^(netflow[^ ]*|opennds) - ' "${manifests[0]}"; then
  echo 'FAIL unexpected application package'
  exit 1
fi
cp "${images[0]}" "$root/baseline.img.gz"
sha256sum "$root/baseline.img.gz" | cut -d ' ' -f 1 > "$root/baseline.sha256"
echo 'PASS ImageBuilder-only baseline generated'
