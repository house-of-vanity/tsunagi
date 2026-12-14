#!/usr/bin/env bash
# The CLI is static musl on each architecture. The x86_64 GUI uses the host's glibc.
set -euo pipefail
arch=${1:?x86_64, aarch64, or armv7}
case "$arch" in
    x86_64) target=x86_64-unknown-linux-musl; deb=amd64; pkg=x86_64 ;;
    aarch64) target=aarch64-unknown-linux-musl; deb=arm64; pkg=aarch64 ;;
    armv7) target=armv7-unknown-linux-musleabihf; deb=armhf; pkg=armv7h ;;
    *) exit 2 ;;
esac
rustup target list --installed | grep -Fx "$target" >/dev/null || {
    echo "Install the stable Rust standard library for $target in the runner image" >&2
    exit 1
}
[[ "$(zig version)" == 0.14.1 ]] || { echo "Expected Zig 0.14.1 in the runner image" >&2; exit 1; }
# The Zig linker reports the ignored GNU ld -O1 flag on musl targets.
RUSTFLAGS="${RUSTFLAGS:-} -A linker_messages" cargo zigbuild --release --locked --target "$target" --bin tsng
agent="${CARGO_TARGET_DIR:-target}/$target/release/tsng"
version=$(sh dist/ci/build-version.sh)
pkgver=${version//-/}
asset=tsunagi-linux-$arch
stage="dist/pkg/$asset"
mkdir -p "$stage"
install -m 755 "$agent" dist/linux/install.sh "$stage/"
install -m 644 README.md dist/linux/tsunagi.service dist/linux/50-tsunagi-resolved.rules "$stage/"
install -m 644 dist/linux/README.md "$stage/INSTALL.md"

bash dist/deb/build-deb.sh "$agent" "$deb" "$version" "tsunagi_${version}_$deb.deb"
bash dist/arch/build-pkg.sh "$agent" "$pkg" "$version" "tsunagi-$pkgver-1-$pkg.pkg.tar.zst"
if [[ "$arch" == x86_64 ]]; then
    cargo build --locked --release --target x86_64-unknown-linux-gnu --bin tsunagi-tray
    tray="${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-gnu/release/tsunagi-tray"
    install -m 755 "$tray" "$stage/"
    install -m 644 dist/linux/tsunagi-tray.desktop dist/linux/tsunagi.svg "$stage/"
    bash dist/deb/build-deb.sh "$agent" "$deb" "$version" "tsunagi-gui_${version}_$deb.deb" "$tray"
    bash dist/arch/build-pkg.sh "$agent" "$pkg" "$version" "tsunagi-gui-$pkgver-1-$pkg.pkg.tar.zst" "$tray"
fi
tar -C dist/pkg -czf "$asset-$version.tar.gz" "$asset"
