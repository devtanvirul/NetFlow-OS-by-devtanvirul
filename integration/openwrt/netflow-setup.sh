#!/bin/sh
# Local console only, offline, inert package. No HTTP bootstrap and no activation.
set -eu
[ "$(id -u)" = 0 ] && [ -t 0 ] && [ -t 2 ] || exit 1
root=/usr/libexec/netflow-candidate
. /usr/share/netflow-candidate/integration/netflow-wired-check.sh
nf_wired_onboarding /sys/class/net || { echo "Refusing setup: management bridge must contain only the two verified wired ports." >&2; exit 1; }
echo "Confirm physical management port labels from the hardware guide; no wireless onboarding."
"$root/db-init"
echo 'NetFlow OS — local offline initial setup'
echo 'Verify the router clock before creating its local certificate.'
date -u
printf 'Continue with this clock? [yes/no] '
read -r answer
[ "$answer" = yes ] || exit 1
"$root/provision" --identity
"$root/provision" --stage-nds
if ! "$root/provision" --ready 2>/dev/null; then
    printf 'Choose administrator username: '
    read -r username
    "$root/provision" --admin "$username"
fi
"$root/provision" --ready
"$root/provision" --fingerprint
echo 'Identity, administrator and private disabled openNDS configuration are initialized. No service was enabled.'
echo 'Export only the public certificate over a trusted local channel and verify its fingerprint.'
echo 'Trust this certificate on your management computer before using HTTPS; never ignore a TLS warning.'
echo 'WAN, Wi-Fi, billing and remote setup remain separate release-gated steps.'
