#!/usr/bin/env bash
# Exit 44 only while the release is unpublished. The caller owns the polling deadline.
set -euo pipefail
server=${1:?Gitea URL}
repo=${2:?repository}
tag=${3:?tag}
sha=${4:?commit}
dest=${5:?archive destination}
api=$server/api/v1/repos/$repo
asset=tsunagi-build-$sha.tar
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
get=(curl --silent --show-error --location --retry 3 --connect-timeout 15 --max-time 180)
code=$("${get[@]}" -o "$work/release" -w '%{http_code}' "$api/releases/tags/$tag")
case "$code" in 404) exit 44 ;; 200) ;; *) echo "Reading release $tag returned HTTP $code" >&2; exit 1 ;; esac
marker="Tsunagi release bundle for $sha"
jq -er --arg tag "$tag" --arg marker "$marker" '
    select(.draft == false and .tag_name == $tag) | .body | split("\n") |
    select(.[0] == $marker) | .[1:] | map(select(length > 0)) |
    if length == 0 then "legacy" elif length <= 512 and all(.[]; test("^[0-9a-f]{64}$"))
    then .[] else error("Invalid release part list") end' "$work/release" > "$work/parts"
base="$server/$repo/releases/download/$tag"
if grep -Fxq legacy "$work/parts"; then
    "${get[@]}" --fail "$base/$asset" -o "$dest"
    exit
fi
: > "$dest"
while IFS= read -r hash; do
    "${get[@]}" --fail --max-filesize 8388608 "$base/$hash.part" -o "$work/part"
    echo "$hash  $work/part" | sha256sum --check --status
    cat "$work/part" >> "$dest"
done < "$work/parts"
