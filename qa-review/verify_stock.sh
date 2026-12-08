#!/bin/bash
# Stock only. Authenticate the release signing key by full published fingerprint.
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
gpg --batch --keyserver hkps://keyserver.ubuntu.com --recv-keys "$primary"
gpg --batch --with-colons --fingerprint "$primary" > "$work/fpr"
test "$(awk -F: '$1=="pub"{p=1;next} p&&$1=="fpr"{print $10;p=0}' "$work/fpr")" = "$primary"
gpg --batch --export "$primary" > "$work/trusted.gpg"
fetch() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 "$base/$1" -o "$work/$1"
}
fetch sha256sums
fetch sha256sums.asc
gpgv --keyring "$work/trusted.gpg" --status-fd 1 "$work/sha256sums.asc" "$work/sha256sums" > "$work/status"
# Only the documented full signing subkey and primary key are accepted.
awk -v s="$signer" -v p="$primary" '$1=="[GNUPG:]"&&$2=="VALIDSIG"{n++;if($3==s&&$NF==p)ok++} END{exit !(n==1&&ok==1)}' "$work/status"
echo "PASS sha256sums signature, signer=$signer"
test "$(awk -v n="$name" '$2==n || $2=="*"n {print $1}' "$work/sha256sums")" = "$pin"
fetch "$name"
(cd "$work"; printf '%s  %s\n' "$pin" "$name" | sha256sum -c -)
mv "$work/$name" "$out/$name"
echo 'PASS OpenWrt 25.12.6 x86/64 generic-ext4-combined non-EFI; same release as NetFlow base'
