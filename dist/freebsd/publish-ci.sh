#!/bin/sh
set -eu
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
base=https://repo.hexor.cy/repos/raw/hexor-freebsd
printf '%s\n' "${SIGNING_KEY:?Missing FREEBSD_PKG_SIGNING_KEY}" > "$tmp/key"
unset SIGNING_KEY
version=$(sh dist/ci/build-version.sh)
sh dist/freebsd/prepare-release.sh packages "$tmp/catalogues" "$tmp/key" "$base" "v$version"
bash dist/freebsd/upload-repo.sh "$tmp/catalogues" "$base" dist/freebsd/tsunagi.pub
