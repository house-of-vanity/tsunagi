#!/usr/bin/env bash
# Wait for the public origin's atomically uploaded bundle. No cross-forge write token.
set -euo pipefail
tag=$(sh dist/ci/build-version.sh tag)
RELEASE_VERSION=$(sh dist/ci/build-version.sh)
export RELEASE_VERSION
sha=$(git rev-parse HEAD)
asset=tsunagi-build-$sha.tar
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
deadline=$((SECONDS + 7200))
while (( SECONDS < deadline )); do
    status=0
    bash dist/ci/fetch-bundle.sh https://gt.hexor.cy ab/tsunagi "$tag" "$sha" "$tmp/$asset" || status=$?
    case "$status" in
        0) python3 dist/ci/release_set.py unpack "$tag" "$sha" "$tmp/$asset" artifacts/gitea; exit ;;
        44) echo "Waiting for Linux and FreeBSD packages at $tag ($sha)…"; sleep 60 ;;
        *) exit "$status" ;;
    esac
done
echo "Gitea has not uploaded $asset. Check its release workflow, then rerun the GitHub publish job." >&2
exit 1
