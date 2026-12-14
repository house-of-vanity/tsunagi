#!/bin/sh
exec /usr/bin/clang++ --target="$TSUNAGI_FREEBSD_TARGET" --sysroot="$TSUNAGI_FREEBSD_SDK" "$@"
