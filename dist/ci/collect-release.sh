#!/usr/bin/env bash
# Wait for the public origin's atomically uploaded bundle. No cross-forge write token.
set -euo pipefail
tag=${GITHUB_REF_NAME:?}
sha=$(git rev-parse HEAD)
asset=tsunagi-build-$sha.tar
url="https://gt.hexor.cy/ab/tsunagi/releases/download/$tag/$asset"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
deadline=$((SECONDS + 7200))
while (( SECONDS < deadline )); do
    code=$(curl -sSL --retry 3 --connect-timeout 15 --max-time 600 -o "$tmp/$asset" -w '%{http_code}' "$url")
    case "$code" in
        200) python3 dist/ci/release_set.py unpack "$tag" "$sha" "$tmp/$asset" artifacts/gitea; exit ;;
        404) echo "Waiting for Linux and FreeBSD release checks at $tag ($sha)…"; sleep 60 ;;
        *) echo "Gitea returned HTTP $code" >&2; exit 1 ;;
    esac
done
echo "Gitea has not uploaded $asset. Check its release workflow, then rerun the GitHub publish job." >&2
exit 1
