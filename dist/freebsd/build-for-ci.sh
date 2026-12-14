#!/bin/sh
# Build both FreeBSD pkg ABIs on the persistent amd64 runner.
set -eu
[ "$(uname -s):$(uname -m)" = FreeBSD:amd64 ] || { echo "Expected FreeBSD amd64" >&2; exit 1; }
case "${1:?amd64 or arm64}" in
    amd64) arch=x86_64; dist=amd64/amd64; base_hash=3768988b151c20f965679062b065c63a977d6bbb9f47fd83695ec2c40790c18f ;;
    arm64) arch=aarch64; dist=arm64/aarch64; base_hash=5b7a46a0abfbe23a1d4454b5600e2efcfce16b705bc7e9c851c37470c035ef98 ;;
    *) exit 2 ;;
esac
target=$arch-unknown-freebsd
uid=$(id -u)
cache=/var/tmp/tsunagi-release-$uid
umask 077
if ! mkdir "$cache" 2>/dev/null; then
    [ ! -L "$cache" ] && [ "$(stat -f '%u:%Lp' "$cache")" = "$uid:700" ] || exit 1
fi
sdk=/opt/tsunagi-sdk/$base_hash
if [ ! -d "$sdk" ]; then
    sdk=$cache/sysroot-$base_hash
fi
if [ ! -d "$sdk" ]; then
    work=$(mktemp -d "$cache/sdk.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    curl -fsSL --retry 3 "https://download.freebsd.org/releases/$dist/15.1-RELEASE/base.txz" -o "$work/base.txz"
    [ "$(sha256 -q "$work/base.txz")" = "$base_hash" ]
    mkdir "$work/root"
    tar -xJ -C "$work/root" -f "$work/base.txz" ./lib ./usr/lib ./usr/include
    # Publish a complete SDK once, including when two release tags start together.
    lockf -k "$cache/sdk.lock" sh -ec '[ -d "$2" ] || mv "$1" "$2"' sh "$work/root" "$sdk"
fi
export TSUNAGI_FREEBSD_TARGET="$arch-unknown-freebsd15.1" TSUNAGI_FREEBSD_SDK="$sdk"
export CARGO_TARGET_DIR="$cache/target" CARGO_INCREMENTAL=0
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
# The local host toolchain compiles build scripts and proc macros for amd64.
# Only target C/C++ invocations and the final link receive the release sysroot.
if ! rustup target list --installed | grep -Fx "$target" >/dev/null; then
    rustup target add "$target"
fi
here=$(cd "$(dirname "$0")" && pwd)
suffix=$(echo "$target" | tr '-' '_')
upper=$(echo "$suffix" | tr '[:lower:]' '[:upper:]')
run_cargo() {
    /usr/bin/time -p env "CC_$suffix=$here/target-clang.sh" "CXX_$suffix=$here/target-clangxx.sh" \
        "AR_$suffix=/usr/bin/ar" "CARGO_TARGET_${upper}_LINKER=$here/target-clang.sh" \
        "CMAKE_TOOLCHAIN_FILE_$suffix=$here/target.cmake" \
        "BINDGEN_EXTRA_CLANG_ARGS_$suffix=--target=$TSUNAGI_FREEBSD_TARGET --sysroot=$sdk" cargo "$@"
}
run_cargo build --locked --target "$target" --release -p tsunagi --bin tsng
binary=$CARGO_TARGET_DIR/$target/release/tsng
# ELF e_machine is little-endian on these two ABIs.
machine=$(od -An -tu1 -j18 -N2 "$binary" | awk '{print $1 ":" $2}')
case "$1:$machine" in
    amd64:62:0) pkgarch=amd64 ;;
    arm64:183:0) pkgarch=aarch64 ;;
    *) echo "Unexpected ELF machine: $machine" >&2; exit 1 ;;
esac
umask 022
version=$(sh dist/ci/build-version.sh)
abi=FreeBSD:15:$pkgarch
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
package=$(sh "$here/build-package.sh" "$binary" "$version" . "$abi")
[ "$(pkg query -F "$package" '%n %q')" = "tsunagi $abi" ]
stage=tsunagi-freebsd-$1
mkdir -p "dist/pkg/$stage"
install -m 755 "$binary" "$here/tsunagi" "dist/pkg/$stage/"
install -m 644 "$here/README.md" "dist/pkg/$stage/"
tar -C dist/pkg -czf "$stage-$version.tar.gz" "$stage"
