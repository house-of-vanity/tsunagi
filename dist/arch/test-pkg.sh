#!/usr/bin/env bash
# Exercise the real packager and pacman's ordering rules on Arch Linux.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for version in 0.1.0-rc.9 0.1.0-rc.10 0.1.0; do
    pkgver="${version//-/}"
    output="$work/tsunagi-${pkgver}-1-x86_64.pkg.tar.zst"
    bash "$here/build-pkg.sh" /usr/bin/true x86_64 "$version" "$output"
    bsdtar -xOf "$output" .PKGINFO > "$work/pkginfo"
    grep -qx "pkgver = 1:${pkgver}-1" "$work/pkginfo"
    grep -qx 'pkgname = tsunagi' "$work/pkginfo"
    bsdtar -tf "$output" | grep -qx 'usr/bin/tsng'
done

test "$(vercmp 1:0.1.0rc.9-1 0.1.0_rc.99-1)" -gt 0
test "$(vercmp 1:0.1.0rc.10-1 1:0.1.0rc.9-1)" -gt 0
test "$(vercmp 1:0.1.0-1 1:0.1.0rc.10-1)" -gt 0

output="$work/tsunagi-gui-0.1.0rc.10-1-x86_64.pkg.tar.zst"
bash "$here/build-pkg.sh" /usr/bin/true x86_64 0.1.0-rc.10 "$output" /usr/bin/true
bsdtar -xOf "$output" .PKGINFO > "$work/pkginfo"
grep -qx 'pkgname = tsunagi-gui' "$work/pkginfo"
grep -qx 'pkgver = 1:0.1.0rc.10-1' "$work/pkginfo"
grep -qx 'depend = tsunagi=1:0.1.0rc.10-1' "$work/pkginfo"
if bsdtar -tf "$output" | grep -Fx 'usr/bin/tsng'; then exit 1; fi
bsdtar -tf "$output" | grep -qx 'usr/bin/tsunagi-tray'
runtime="$work/openwebui"
mkdir -p "$runtime/python/bin" "$runtime/packages/open_webui"
cp /usr/bin/true "$runtime/python/bin/python3.12"
output="$work/tsunagi-client-openwebui-0.1.0rc.10-1-x86_64.pkg.tar.xz"
if bash "$here/build-pkg.sh" "" x86_64 0.1.0-rc.10 "$output" "" "$runtime"; then
    echo "Packager accepted a runtime without Open WebUI" >&2
    exit 1
fi
touch "$runtime/packages/open_webui/main.py"
bash "$here/build-pkg.sh" /usr/bin/true x86_64 0.1.0-rc.10 "$output" "" "$runtime"
bsdtar -xOf "$output" .PKGINFO > "$work/pkginfo"
grep -qx 'pkgname = tsunagi-client-openwebui' "$work/pkginfo"
grep -qx 'depend = tsunagi-gui=1:0.1.0rc.10-1' "$work/pkginfo"
bsdtar -tf "$output" > "$work/files"
grep -qx 'usr/lib/tsunagi/openwebui/python/bin/python3.12' "$work/files"
if grep -E '^(\.INSTALL|usr/bin/)' "$work/files"; then exit 1; fi

# Give pacman a private, offline database containing only this release. Treat
# the distro libraries as installed so we exercise our dependency chain.
mkdir -p "$work/db/local" "$work/db/sync" "$work/cache"
repo-add "$work/components.db.tar.gz" "$work/"*0.1.0rc.10-1-x86_64.pkg.tar.*
cp "$work/components.db.tar.gz" "$work/db/sync/components.db"
printf '[options]\nArchitecture = x86_64\nSigLevel = Never\n[components]\nServer = file://%s\n' "$work" > "$work/pacman.conf"
assumed=()
for pkg in shadow glibc gtk3 libayatana-appindicator libxkbcommon wayland libx11 libglvnd; do
    assumed+=(--assume-installed "$pkg=999")
done
pacman --config "$work/pacman.conf" --dbpath "$work/db" --cachedir "$work/cache" \
    "${assumed[@]}" -Sp --print-format '%n' tsunagi-client-openwebui > "$work/transaction"
printf '%s\n' tsunagi tsunagi-gui tsunagi-client-openwebui > "$work/expected"
diff -u "$work/expected" "$work/transaction"
echo 'Arch packaging and version-order checks passed'
