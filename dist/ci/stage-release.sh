#!/usr/bin/env bash
# Gitea publishes one atomic handoff, after every origin build has finished.
set -euo pipefail
tag=$(sh dist/ci/build-version.sh tag)
RELEASE_VERSION=$(sh dist/ci/build-version.sh)
export RELEASE_VERSION
sha=$(git rev-parse HEAD)
asset=tsunagi-build-$sha.tar
api="${GITHUB_SERVER_URL:?}/api/v1/repos/${GITHUB_REPOSITORY:?}"
auth=(-H "Authorization: token ${TOKEN:?Missing Gitea repository token}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

marker="Tsunagi release bundle for $sha"
# Check the actual tag endpoint: a hash-looking name also resolves as a commit.
tag_url="$api/tags/$tag"
status=$(curl -sS --retry 3 "${auth[@]}" -o "$tmp/tag" -w '%{http_code}' "$tag_url")
if [[ "$status" == 404 && "$tag" == "${sha:0:12}" ]]; then
    jq -n --arg name "$tag" --arg sha "$sha" '{tag_name:$name,target:$sha}' > "$tmp/tag-request"
    # A concurrent push of the same commit, or the mirror, may win creation.
    curl -fsS "${auth[@]}" --json "@$tmp/tag-request" "$api/tags" -o /dev/null || echo "Checking tag after creation attempt"
    curl -fsS --retry 3 "${auth[@]}" "$tag_url" -o "$tmp/tag"
elif [[ "$status" != 200 ]]; then
    echo "Reading Gitea tag $tag returned HTTP $status" >&2
    exit 1
fi
jq -e --arg sha "$sha" '.commit.sha == $sha' "$tmp/tag" >/dev/null || { echo "Gitea tag points to another commit" >&2; exit 1; }

# A completed rerun reuses the first verified set, even if a packaging timestamp differs.
status=0
bash dist/ci/fetch-bundle.sh "$GITHUB_SERVER_URL" "$GITHUB_REPOSITORY" "$tag" "$sha" "$tmp/$asset" || status=$?
case "$status" in
    0) python3 dist/ci/release_set.py unpack "$tag" "$sha" "$tmp/$asset" checked; exit ;;
    44) ;;
    *) exit "$status" ;;
esac
python3 dist/ci/release_set.py pack "$tag" "$sha" artifacts "$tmp/$asset"
status=$(curl -sS --retry 3 "${auth[@]}" -o "$tmp/release.json" -w '%{http_code}' "$api/releases/tags/$tag")
case "$status" in
    200) jq -e '.draft == true' "$tmp/release.json" >/dev/null || { echo "Published Gitea release has no matching commit bundle" >&2; exit 1; } ;;
    404)
        # Some server versions expose drafts only via the authenticated release list.
        for ((page=1;;page++)); do
            curl -fsS --retry 3 "${auth[@]}" "$api/releases?draft=true&limit=50&page=$page" > "$tmp/list"
            if jq -e --arg tag "$tag" '.[] | select(.draft and .tag_name == $tag)' "$tmp/list" > "$tmp/release.json"; then
                break
            fi
            if jq -e 'length == 0' "$tmp/list" >/dev/null; then
                jq -n --arg tag "$tag" --arg commit "$sha" --arg marker "$marker" \
                    '{tag_name:$tag,target_commitish:$commit,draft:true,body:$marker,name:("tsunagi "+$tag),prerelease:(($tag|startswith("v")|not) or ($tag|contains("-")))}' |
                    curl -fsS "${auth[@]}" --json @- "$api/releases" > "$tmp/release.json"
                break
            fi
        done ;;
    *) echo "Reading Gitea release returned HTTP $status" >&2; exit 1 ;;
esac
id=$(jq -er --arg tag "$tag" --arg marker "$marker" \
    'select(.draft and .tag_name == $tag and .body == $marker) | .id | numbers' "$tmp/release.json")
# A proxy can time out after the server accepted a POST. Content-addressed parts
# let the next attempt recognise accepted bytes without replacing an attachment.
split -b 8M -a 4 -d "$tmp/$asset" "$tmp/part-"
printf '%s\n' "$marker" > "$tmp/body"
has_part() {
    jq -e --arg name "$name" --argjson bytes "$bytes" \
        'any(.assets[]?; .name == $name and .size == $bytes)' "$tmp/release.json" >/dev/null
}
for part in "$tmp"/part-*; do
    hash=$(sha256sum "$part" | cut -d ' ' -f1)
    name=$hash.part
    bytes=$(stat -c '%s' "$part")
    printf '%s\n' "$hash" >> "$tmp/body"
    for attempt in 1 2 3; do
        if has_part; then break; fi
        echo "Uploading ${part##*/} ($bytes bytes), attempt $attempt"
        if curl -fsS --connect-timeout 15 --max-time 180 "${auth[@]}" -F "attachment=@$part;filename=$name" \
            "$api/releases/$id/assets?name=$name" -o "$tmp/upload.json" &&
            jq -e --arg name "$name" --argjson bytes "$bytes" \
                '.name == $name and .size == $bytes' "$tmp/upload.json" >/dev/null; then break; fi
        curl -fsS --retry 3 "${auth[@]}" "$api/releases/$id" -o "$tmp/release.json"
        if [[ "$attempt" == 3 ]]; then
            has_part
        fi
    done
done
python3 dist/ci/release_set.py unpack "$tag" "$sha" "$tmp/$asset" checked
jq -n --rawfile body "$tmp/body" '{draft:false,body:$body}' > "$tmp/publish.json"
echo "Publishing verified release bundle for $sha"
curl -fsS --retry 3 "${auth[@]}" -X PATCH --json "@$tmp/publish.json" "$api/releases/$id" >/dev/null
