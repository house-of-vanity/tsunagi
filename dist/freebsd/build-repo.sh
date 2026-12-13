#!/bin/sh
# Assemble a single-package catalogue for the ABI recorded inside the package.
set -eu
package=${1:?package path}
key=${2:?private signing key path}
public=${3:?trusted public key path}
repo=${4:?catalogue directory}
openssl pkey -in "$key" -pubout | cmp -s "$public" - || {
    echo "FreeBSD signing key does not match the client public key" >&2; exit 1;
}
test "$(pkg query -F "$package" '%n')" = tsunagi
version=$(pkg query -F "$package" '%v')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/All" "$repo/All"
# Give each payload a permanent URL. Clients holding a previous catalogue
# can finish their download while the next version is being published.
digest=$(sha256 -q "$package")
name="tsunagi-$version-$digest.pkg"
cp "$package" "$work/All/$name"
pkg repo -q -o "$repo" "$work" "rsa:$key"
mv "$work/All/$name" "$repo/All/$name"
