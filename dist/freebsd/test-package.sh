#!/bin/sh
# Run on a disposable FreeBSD host. Exercise pkg against an isolated database and root.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
bin=${1:?path to release tsng}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
repo=$tmp/repo
mkdir -p "$tmp/repos" "$tmp/root" "$tmp/db" "$tmp/cache"
openssl genrsa -out "$tmp/key" 2048 2>/dev/null
openssl pkey -in "$tmp/key" -pubout -out "$tmp/pub"
cat > "$tmp/repos/Tsunagi.conf" <<CONF
Tsunagi: { url: "file://$repo", signature_type: "pubkey", pubkey: "$tmp/pub" }
CONF
client() {
    pkg -o "PKG_DBDIR=$tmp/db" -o "PKG_CACHEDIR=$tmp/cache" -R "$tmp/repos" "$@"
}
for version in 1.2.3-rc1 1.2.3; do
    package=$(sh "$here/build-package.sh" "$bin" "$version" "$tmp/pkg")
    sh "$here/build-repo.sh" "$package" "$tmp/key" "$tmp/pub" "$repo"
    client update -f
    if [ "$version" = 1.2.3-rc1 ]; then op=install; else op=upgrade; fi
    client -r "$tmp/root" "$op" -y -r Tsunagi tsunagi
    test "$(client -r "$tmp/root" query '%v' tsunagi)" = "$(pkg query -F "$package" '%v')"
    cmp "$bin" "$tmp/root/usr/local/bin/tsng"
    test -x "$tmp/root/usr/local/etc/rc.d/tsunagi"
    test -f "$tmp/root/usr/local/share/doc/tsunagi/README.md"
done
# Clients must reject a catalogue signed by another key.
openssl genrsa -out "$tmp/other" 2048 2>/dev/null
openssl pkey -in "$tmp/other" -pubout -out "$tmp/pub"
# pkg 2.9 may return success after removing an invalid repo. Check the actual
# rejection and that the package is unavailable in a fresh client database.
mv "$tmp/db" "$tmp/trusted-db"
mkdir "$tmp/db"
client update -f > "$tmp/rejection" 2>&1 || :
grep -iq "invalid signature" "$tmp/rejection"
if client rquery -U -r Tsunagi '%n' tsunagi | grep -qx tsunagi; then
    echo "accepted an untrusted signing key" >&2; exit 1
fi
