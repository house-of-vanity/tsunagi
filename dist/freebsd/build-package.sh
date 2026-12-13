#!/bin/sh
# Build on the target FreeBSD ABI. Print the resulting package path.
set -eu
binary=${1:?path to tsng}
version=${2:?release version without v}
output=${3:?output directory}
here=$(cd "$(dirname "$0")" && pwd)
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.?[0-9]+)?$' || {
    echo "Unsupported FreeBSD release version: $version" >&2; exit 1;
}
pkgver=$(echo "$version" | tr -d '-')
abi=$(pkg config ABI)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
prefix=$work/root/usr/local
mkdir -p "$prefix/bin" "$prefix/etc/rc.d" "$prefix/share/doc/tsunagi" "$output"
install -m755 "$binary" "$prefix/bin/tsng"
install -m755 "$here/tsunagi" "$prefix/etc/rc.d/tsunagi"
install -m644 "$here/README.md" "$prefix/share/doc/tsunagi/README.md"
cat > "$work/+MANIFEST" <<MANIFEST
name: tsunagi
origin: net/tsunagi
version: "$pkgver"
abi: "$abi"
comment: "Private mesh VPN agent"
desc: "Command-line agent for authenticated private mesh networks."
www: "https://github.com/house-of-vanity/tsunagi"
maintainer: "ab@hexor.cy"
prefix: /usr/local
licenses: [WTFPL]
MANIFEST
printf '%s\n' '@owner root' '@group wheel' bin/tsng etc/rc.d/tsunagi share/doc/tsunagi/README.md > "$work/plist"
pkg create -q -t "${SOURCE_DATE_EPOCH:-0}" -r "$work/root" -m "$work" -p "$work/plist" -o "$output"
package=$output/tsunagi-$pkgver.pkg
asset=$output/tsunagi-freebsd-${abi##*:}-$version.pkg
mv "$package" "$asset"
printf '%s\n' "$asset"
