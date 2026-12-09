#!/bin/bash
# Official stock and ImageBuilder archives only; no NetFlow packages.
set -euo pipefail
umask 077
test "$#" = 1
out=$1
mkdir -p "$out"
base=https://downloads.openwrt.org/releases/25.12.6/targets/x86/64
name=openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz
pin=f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499
primary=8A8BC12F46B836C0F9CDB36F1D53D1877742E911
signer=92C561DE55AE6552F3C736B82B0151090606D1D9
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -m 700 "$work/gnupg"
export GNUPGHOME="$work/gnupg"
# The keyserver transports public bytes; the independent OpenWrt keyring
# commit pins the trust identity, not the keyserver's response.
keyserver=hkps://keyserver.ubuntu.com
official=https://git.openwrt.org/keyring/
echo "GPG public key source: $keyserver"
echo "Official fingerprint source: $official (commit 6b42a5c8b7dc049b899869b2a1b94daf69ceb2f5)"
echo "Expected primary fingerprint: $primary"
echo "Expected signing subkey fingerprint: $signer"
gpg --batch --keyserver "$keyserver" --recv-keys "$primary"
gpg --batch --with-colons --with-subkey-fingerprint --fingerprint "$primary" > "$work/fpr"
actual_primary=$(awk -F: '$1=="pub"{p=1;next} p&&$1=="fpr"{print $10;p=0}' "$work/fpr")
actual_signers=$(awk -F: '$1=="sub"{p=1;next} p&&$1=="fpr"{print $10;p=0}' "$work/fpr")
printf 'Imported primary fingerprint: %s\nImported subkey fingerprint(s):\n%s\n' "$actual_primary" "$actual_signers"
test "$actual_primary" = "$primary"
printf '%s\n' "$actual_signers" | grep -Fxq "$signer"
echo 'PASS imported public key fingerprint and expected signing subkey match'
gpg --batch --export "$primary" > "$work/trusted.gpg"
fetch() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 "$base/$1" -o "$work/$1"
}
fetch sha256sums
fetch sha256sums.asc
gpgv --keyring "$work/trusted.gpg" --status-fd 1 "$work/sha256sums.asc" "$work/sha256sums" > "$work/status"
# Only the documented full signing subkey and primary key are accepted.
awk -v s="$signer" -v p="$primary" '$1=="[GNUPG:]"&&$2=="VALIDSIG"{n++;if($3==s&&$NF==p)ok++} END{exit !(n==1&&ok==1)}' "$work/status"
awk '$1=="[GNUPG:]"&&$2=="VALIDSIG"{print "Verified signature signer: "$3"; verified primary: "$NF}' "$work/status"
echo "PASS sha256sums signature, signer=$signer"
test "$(awk -v n="$name" '$2==n || $2=="*"n {print $1}' "$work/sha256sums")" = "$pin"
fetch "$name"
(cd "$work"; printf '%s  %s\n' "$pin" "$name" | sha256sum -c -)
mv "$work/$name" "$out/$name"
archive=openwrt-imagebuilder-25.12.6-x86-64.Linux-x86_64.tar.zst
archive_pin=a792e29bd2233cda67a0823030bfb53c0b61fbb3836b2063e88adf89730d563b
test "$(awk -v n="$archive" '$2==n || $2=="*"n {print $1}' "$work/sha256sums")" = "$archive_pin"
. "$(dirname "$0")/../scripts/fetch_imagebuilder.sh"
fetch_pinned_archive "$base/$archive" "$out/$archive" 2147483648 "$archive_pin" bounded
echo 'PASS ImageBuilder signed-list pin and archive digest'
echo 'PASS OpenWrt 25.12.6 x86/64 generic-ext4-combined non-EFI; same release as NetFlow base'
