#!/bin/sh
set -eu

case "${1:-}" in
    amd64) arch=x86_64; release_dir=amd64/amd64 ;;
    arm64) arch=aarch64; release_dir=arm64/aarch64 ;;
    *) echo "usage: $0 amd64|arm64" >&2; exit 2 ;;
esac
target="$arch-unknown-freebsd"
release=15.1-RELEASE
release_url="https://download.freebsd.org/releases/$release_dir/$release"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sysroot="$work/sysroot"
mkdir "$sysroot"

curl -fsSL --retry 3 "$release_url/MANIFEST" -o "$work/MANIFEST"
curl -fsSL --retry 3 "$release_url/base.txz" -o "$work/base.txz"
hash=$(awk '$1 == "base.txz" { print $2 }' "$work/MANIFEST")
printf '%s  %s\n' "$hash" "$work/base.txz" | shasum -a 256 -c -
tar -xJ -C "$sysroot" -f "$work/base.txz" ./lib ./usr/lib ./usr/include

host=$(rustc -vV | awk '$1 == "host:" { print $2 }')
llvm="$(rustc --print sysroot)/lib/rustlib/$host/bin"
rustup target add "$target"
rustup component add llvm-tools

cat > "$work/clang" <<'WRAPPER'
#!/bin/sh
exec /usr/bin/clang --target="$TSUNAGI_FREEBSD_TARGET" --sysroot="$TSUNAGI_FREEBSD_SYSROOT" \
    --ld-path="$TSUNAGI_FREEBSD_LLD" "$@"
WRAPPER
chmod +x "$work/clang"

export TSUNAGI_FREEBSD_TARGET="$target" TSUNAGI_FREEBSD_SYSROOT="$sysroot"
export TSUNAGI_FREEBSD_LLD="$llvm/gcc-ld/ld.lld"
export CMAKE_SYSROOT="$sysroot"
cargo_target=$(printf '%s' "$target" | tr '[:lower:]-' '[:upper:]_')
c_target=$(printf '%s' "$target" | tr '-' '_')
env "CARGO_TARGET_${cargo_target}_LINKER=$work/clang" \
    "CC_${c_target}=/usr/bin/clang" "CFLAGS_${c_target}=--sysroot=$sysroot" \
    "AR_${c_target}=$llvm/llvm-ar" \
    cargo build --locked --release --target "$target" -p tsunagi --bin tsng
