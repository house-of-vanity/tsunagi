#!/usr/bin/env bash
# Gitea publishes one atomic handoff, after every origin build has finished.
set -euo pipefail
tag=${GITHUB_REF_NAME:?}
sha=$(git rev-parse HEAD)
asset=tsunagi-build-$sha.tar
api="${GITHUB_SERVER_URL:?}/api/v1/repos/${GITHUB_REPOSITORY:?}"
url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/releases/download/$tag/$asset"
auth=(-H "Authorization: token ${TOKEN:?Missing Gitea repository token}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

marker="Tsunagi release bundle for $sha"
remote=$(curl -fsS --retry 3 "$api/tags/$tag" | jq -er .commit.sha)
[[ "$remote" == "$sha" ]] || { echo "Gitea tag moved" >&2; exit 1; }

# A completed rerun reuses the first verified set, even if a packaging timestamp differs.
existing=$(curl -sSL --retry 3 -o "$tmp/$asset" -w '%{http_code}' "$url")
case "$existing" in
    200) python3 dist/ci/release_set.py unpack "$tag" "$sha" "$tmp/$asset" checked; exit ;;
    404) ;;
    *) echo "Reading existing release bundle returned HTTP $existing" >&2; exit 1 ;;
esac
python3 dist/ci/release_set.py pack "$tag" "$sha" artifacts "$tmp/$asset"
status=$(curl -sS "${auth[@]}" -o "$tmp/release.json" -w '%{http_code}' "$api/releases/tags/$tag")
case "$status" in
    200) jq -e '.draft == true' "$tmp/release.json" >/dev/null || { echo "Published Gitea release has no matching commit bundle" >&2; exit 1; } ;;
    404)
        # Some server versions expose drafts only via the authenticated release list.
        for ((page=1;;page++)); do
            curl -fsS "${auth[@]}" "$api/releases?draft=true&limit=50&page=$page" > "$tmp/list"
            if jq -e --arg tag "$tag" '.[] | select(.draft and .tag_name == $tag)' "$tmp/list" > "$tmp/release.json"; then
                break
            fi
            if jq -e 'length == 0' "$tmp/list" >/dev/null; then
                jq -n --arg tag "$tag" --arg commit "$sha" --arg marker "$marker" \
                    '{tag_name:$tag,target_commitish:$commit,draft:true,body:$marker,name:("tsunagi "+$tag),prerelease:($tag|contains("-"))}' |
                    curl -fsS "${auth[@]}" --json @- "$api/releases" > "$tmp/release.json"
                break
            fi
        done ;;
    *) echo "Reading Gitea release returned HTTP $status" >&2; exit 1 ;;
esac
id=$(jq -er --arg tag "$tag" --arg marker "$marker" \
    'select(.draft and .tag_name == $tag and .body == $marker) | .id | numbers' "$tmp/release.json")
# Replace only our own hidden attachment if a previous attempt ended before publication.
if prior=$(jq -er --arg name "$asset" '.assets[]? | select(.name == $name) | .id | numbers' "$tmp/release.json"); then
    curl -fsS "${auth[@]}" -X DELETE "$api/releases/$id/assets/$prior" >/dev/null
fi
curl -fsS "${auth[@]}" -F "attachment=@$tmp/$asset" "$api/releases/$id/assets?name=$asset" > "$tmp/upload.json"
jq -e --arg name "$asset" --argjson bytes "$(stat -c '%s' "$tmp/$asset")" \
    '.name == $name and .size == $bytes' "$tmp/upload.json" >/dev/null
python3 dist/ci/release_set.py unpack "$tag" "$sha" "$tmp/$asset" checked
curl -fsS "${auth[@]}" -X PATCH --json '{"draft":false}' "$api/releases/$id" >/dev/null
