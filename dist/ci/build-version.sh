#!/bin/sh
# Use a fixed prefix length on both forges, including in shallow checkouts.
set -eu
sha=$(git rev-parse --verify HEAD)
short=$(printf %.12s "$sha")
case ${GITHUB_REF:-} in
    refs/tags/v*)
        tag=${GITHUB_REF#refs/tags/}
        version=${tag#v} ;;
    *)
        tag=$short
        base=$(git show HEAD:crates/tsunagi/Cargo.toml | sed -n 's/^version = "\([^"]*\)"$/\1/p')
        version=${base%%-*}-dev.$(git show -s --format=%ct HEAD).g$short ;;
esac
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-((alpha|beta|rc)\.?[0-9]+|dev\.[0-9]+\.g[0-9a-f]{12}))?$' || {
    echo 'Expected a supported Tsunagi package version' >&2
    exit 1
}
case ${1:-version} in
    version) printf '%s\n' "$version" ;;
    tag) printf '%s\n' "$tag" ;;
    *) exit 2 ;;
esac
