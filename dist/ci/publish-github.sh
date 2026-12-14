#!/usr/bin/env bash
# Keep an in-progress release private. A retry never changes a published asset.
set -euo pipefail
tag=${GITHUB_REF_NAME:?}
sha=$(git rev-parse HEAD)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
repo=(--repo "${GITHUB_REPOSITORY:?}")
resolved=$(gh api "repos/$GITHUB_REPOSITORY/commits/$tag" --jq .sha)
[[ "$resolved" == "$sha" ]] || { echo "GitHub tag moved" >&2; exit 1; }
gh_release_url() { gh release view "$tag" "${repo[@]}" --json apiUrl --jq .apiUrl; }
if ! url=$(gh_release_url); then
    prerelease=()
    case "$tag" in *-*) prerelease=(--prerelease) ;; esac
    gh release create "$tag" "${repo[@]}" --title "tsunagi $tag" --generate-notes --verify-tag --draft "${prerelease[@]}"
    url=$(gh_release_url)
fi
gh api "$url" > "$tmp/meta.json"
manifest=$tmp/checksums.json
if jq -e '.draft == false' "$tmp/meta.json" >/dev/null; then
    gh release download "$tag" "${repo[@]}" --pattern checksums.json --dir "$tmp"
    python3 dist/ci/release_set.py verify "$tag" "$sha" "$manifest" "$tmp/meta.json"
    exit
fi
python3 dist/ci/release_set.py github "$tag" "$sha" artifacts "$manifest" > "$tmp/files"
mapfile -t files < "$tmp/files"
gh release upload "$tag" "${repo[@]}" --clobber "${files[@]}" "$manifest"
gh api "$url" > "$tmp/meta.json"
python3 dist/ci/release_set.py verify "$tag" "$sha" "$manifest" "$tmp/meta.json"
gh release edit "$tag" "${repo[@]}" --draft=false
