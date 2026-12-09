#!/usr/bin/env bash
# Assemble an Arch Linux package from prebuilt Tsunagi binaries or a native WebUI runtime.
#
# Usage: build-pkg.sh <agent> <arch> <version> <output> [tray] [webui-directory]
# Without optional arguments build the agent. A tray or runtime produces its
# own package; the dependency chain is runtime -> tray -> agent.
# Needs bsdtar (libarchive-tools), zstd and xz on the builder.
set -euo pipefail

binary="$1"
arch="$2"
version="$3"
output="$4"
tray="${5:-}"
runtime="${6:-}"

here="$(cd "$(dirname "$0")" && pwd)"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT

# Attach the prerelease suffix directly: vercmp orders 0.1.0rc.9 < 0.1.0,
# whereas the old 0.1.0_rc.9 spelling sorts ABOVE the stable release. Epoch 1
# ensures existing installations can upgrade from the old spelling as well.
# The epoch is metadata only; it does not appear in package filenames.
pkgver="$(printf '%s' "$version" | tr -d '-')"
pkgrel=1
epoch=1

metadata=(.PKGINFO)
owner=(--uid 0 --gid 0 --uname root --gname root)
compress=(zstd -c -19 -T0)
release="${epoch}:${pkgver}-${pkgrel}"
if [[ -n "$runtime" ]]; then
    # The Git-backed legacy mirror accepts only its original four .zst assets.
    # Publish the larger runtime through the full pacman repository and releases.
    [[ "$output" == *.pkg.tar.xz ]] || { echo "Expected .pkg.tar.xz for Open WebUI" >&2; exit 1; }
    compress=(xz -c -3 -T2)
    pkgname=tsunagi-client-openwebui
    pkgdesc="Local Open WebUI runtime for the Tsunagi tray"
    relations="depend = tsunagi-gui=$release"$'\n'
    test -x "$runtime/python/bin/python3.12"
    test -f "$runtime/packages/open_webui/main.py"
    install -d "$root/usr/lib/tsunagi/openwebui"
    cp -a "$runtime/." "$root/usr/lib/tsunagi/openwebui/"
elif [[ -n "$tray" ]]; then
    pkgname=tsunagi-gui
    pkgdesc="Desktop tray for the Tsunagi agent"
    relations="depend = tsunagi=$release"$'\n'
    # What the tray and its window load at run time; none of it is linked in
    # statically, so pacman has to be told.
    glibc_min=$(bash "$here/../linux/required-glibc.sh" "$tray")
    for dep in "glibc>=$glibc_min" gtk3 libayatana-appindicator libxkbcommon wayland libx11 libglvnd; do
        relations+="depend = ${dep}"$'\n'
    done
    install -D -m 0755 "$tray" "$root/usr/bin/tsunagi-tray"
    install -D -m 0644 "$here/../linux/tsunagi-tray.desktop" \
        "$root/usr/share/applications/tsunagi-tray.desktop"
    install -D -m 0644 "$here/../linux/tsunagi.svg" \
        "$root/usr/share/icons/hicolor/scalable/apps/tsunagi.svg"
else
    pkgname=tsunagi
    pkgdesc="Serverless private mesh networking agent"
    relations=$'depend = shadow\n'
    install -m 0644 "$here/agent.install" "$root/.INSTALL"
    metadata+=(.INSTALL)
    install -D -m 0755 "$binary" "$root/usr/bin/tsng"

    mkdir -p "$root/usr/lib/systemd/system"
    sed 's#/usr/local/bin/tsng#/usr/bin/tsng#' \
        "$here/../linux/tsunagi.service" > "$root/usr/lib/systemd/system/tsunagi.service"
    chmod 0644 "$root/usr/lib/systemd/system/tsunagi.service"

    install -D -m 0644 "$here/../linux/50-tsunagi-resolved.rules" \
        "$root/usr/share/polkit-1/rules.d/50-tsunagi-resolved.rules"
    install -D -m 0644 "$here/../../README.md" "$root/usr/share/doc/tsunagi/README.md"
    install -D -m 0644 "$here/../linux/README.md" "$root/usr/share/doc/tsunagi/INSTALL.md"
fi

# Installed size (payload only), before the metadata files are written.
size="$(du -sb "$root/usr" | cut -f1)"

cat > "$root/.PKGINFO" <<PKGINFO
pkgname = ${pkgname}
pkgver = ${epoch}:${pkgver}-${pkgrel}
pkgdesc = ${pkgdesc}
url = https://github.com/house-of-vanity/tsunagi
builddate = $(date +%s)
packager = AB <ab@hexor.cy>
size = ${size}
arch = ${arch}
${relations}license = WTFPL
PKGINFO

# .MTREE over the metadata and payload (not over itself), gzip-compressed, as
# pacman expects.
(
    cd "$root"
    LANG=C bsdtar -czf .MTREE --format=mtree "${owner[@]}" \
        --options='!all,use-set,type,uid,gid,mode,time,size,md5,sha256,link' \
        "${metadata[@]}" usr
)

# Pack with .PKGINFO first, then the rest, and zstd-compress.
(
    cd "$root"
    bsdtar -cf - "${owner[@]}" "${metadata[@]}" .MTREE usr
) | "${compress[@]}" > "$output"

echo "built $output"
