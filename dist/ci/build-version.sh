#!/bin/sh
# Both forges package the version from the pushed release tag.
set -eu
case ${GITHUB_REF:-} in
    refs/tags/v*) tag=${GITHUB_REF#refs/tags/} ;;
    *) echo 'Expected a pushed Tsunagi release tag such as v2.0.1' >&2; exit 1 ;;
esac
version=${tag#v}
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.?[0-9]+)?$' || {
    echo 'Expected a supported Tsunagi package version' >&2
    exit 1
}
case ${1:-version} in
    version) printf '%s\n' "$version" ;;
    tag) printf '%s\n' "$tag" ;;
    *) exit 2 ;;
esac
