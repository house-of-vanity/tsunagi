#!/usr/bin/env bash
# Keep an in-progress release private. A retry never changes a published asset.
set -euo pipefail
tag=$(sh dist/ci/build-version.sh tag)
RELEASE_VERSION=$(sh dist/ci/build-version.sh)
export RELEASE_VERSION
sha=$(git rev-parse HEAD)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
repo=(--repo "${GITHUB_REPOSITORY:?}")
tag_ref="repos/$GITHUB_REPOSITORY/git/ref/tags/$tag"
if [[ "$tag" == "${sha:0:12}" ]] && ! gh api "$tag_ref" --silent; then
    gh api --method POST "repos/$GITHUB_REPOSITORY/git/refs" -f "ref=refs/tags/$tag" -f "sha=$sha" --silent ||
        echo "Checking tag after creation attempt"
fi
gh api "$tag_ref" > "$tmp/ref"
# Peel annotated release tags too, including tags copied by the origin mirror.
type=$(jq -er .object.type "$tmp/ref")
resolved=$(jq -er .object.sha "$tmp/ref")
while [[ "$type" == tag ]]; do
    gh api "repos/$GITHUB_REPOSITORY/git/tags/$resolved" > "$tmp/ref"
    type=$(jq -er .object.type "$tmp/ref")
    resolved=$(jq -er .object.sha "$tmp/ref")
done
[[ "$type" == commit && "$resolved" == "$sha" ]] || { echo "GitHub tag points to another commit" >&2; exit 1; }
gh_release_url() { gh release view "$tag" "${repo[@]}" --json apiUrl --jq .apiUrl; }
if ! url=$(gh_release_url); then
    prerelease=()
    case "$tag" in v*-*|[0-9a-f]*) prerelease=(--prerelease --latest=false) ;; esac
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
