#!/usr/bin/env bash
# Publish the signed catalogues with a repository-scoped deploy token.
set -euo pipefail
repo=${1:?prepared catalogue tree}
base=${2:?raw repository URL}
public=${3:?public key}
auth=(-H "Authorization: Bearer ${OA_TOKEN:?missing OpenArtifact token}")
upload() {
    local file=$1 path=$2
    curl --fail --silent --show-error --retry 3 "${auth[@]}" --upload-file "$file" "$base/$path" >/dev/null
}
upload "$public" tsunagi.pub
shopt -s nullglob
for catalogue in "$repo"/FreeBSD:15:*/*/data.pkg; do
    dir=${catalogue%/*}
    path=${dir#"$repo"/}
    packages=("$dir"/All/*.pkg)
    [[ ${#packages[@]} == 1 ]]
    upload "${packages[0]}" "$path/All/${packages[0]##*/}"
    for name in meta meta.conf packagesite.pkg data.pkg; do
        upload "$dir/$name" "$path/$name"
    done
done
