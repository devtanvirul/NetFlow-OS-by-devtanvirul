#!/bin/sh
# Host build only. Fetch immutable reviewed upstream commit; no installation.
set -eu
[ "$#" = 1 ] && [ ! -e "$1" ] || exit 1
git init -q "$1"
git -C "$1" -c protocol.file.allow=never fetch --depth=1 https://github.com/openNDS/openNDS.git refs/tags/v11.2.0
[ "$(git -C "$1" rev-parse 'FETCH_HEAD^{commit}')" = aff37fd94396f4e918bf745a2d17c93b7c394360 ] || exit 1
git -C "$1" checkout -q --detach FETCH_HEAD
grep -Fx '#define VERSION "11.2.0"' "$1/src/conf.h"
echo 'PASS: pinned openNDS v11.2.0 source commit verified'
