#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/release-packages.sh"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
if release_packages "$dir"; then exit 1; fi
touch "$dir/app.deb"
if release_packages "$dir"; then exit 1; fi
for ext in zst xz; do
  touch "$dir/app.pkg.tar.$ext"
  release_packages "$dir"
  [[ ${#release_files[@]} == 2 && ${release_files[1]} == "$dir/app.pkg.tar.$ext" ]]
  rm "$dir/app.pkg.tar.$ext"
done
touch "$dir/app.pkg.tar.zst" "$dir/legacy.pkg.tar.xz"
release_packages "$dir"
[[ ${#release_files[@]} == 3 ]]
rm "$dir/app.deb"
if release_packages "$dir"; then exit 1; fi
