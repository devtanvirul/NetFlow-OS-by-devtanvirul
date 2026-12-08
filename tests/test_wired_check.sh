#!/bin/sh
# Host fixture only.
set -eu
. integration/openwrt/netflow-wired-check.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/br-lan/brif/lan3" "$tmp/br-lan/brif/lan4"
nf_wired_onboarding "$tmp"
mkdir "$tmp/br-lan/brif/phy0-ap0"
if nf_wired_onboarding "$tmp"; then exit 1; fi
rmdir "$tmp/br-lan/brif/phy0-ap0" "$tmp/br-lan/brif/lan4"
if nf_wired_onboarding "$tmp"; then exit 1; fi
echo 'PASS: wired-only onboarding rejects wireless and incomplete bridge members'
