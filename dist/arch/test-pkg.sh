#!/usr/bin/env bash
# Exercise the real packager and pacman's ordering rules using pacman and makepkg.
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
    "${assumed[@]}" -Sp --print-format '%n' tsunagi-gui > "$work/transaction"
printf '%s\n' tsunagi tsunagi-gui > "$work/expected"
diff -u "$work/expected" "$work/transaction"
echo 'Arch packaging and version-order checks passed'
