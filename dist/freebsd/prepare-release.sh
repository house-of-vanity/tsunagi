#!/bin/sh
# The publishing job serializes this comparison and the subsequent uploads.
set -eu
assets=${1:?directory of checked release packages}
output=${2:?output directory}
key=${3:?private signing key path}
base=${4:?raw repository URL}
tag=${5:?release tag}
here=$(cd "$(dirname "$0")" && pwd)
case "$tag" in *-*) channel=testing ;; *) channel=latest ;; esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for arch in amd64 aarch64; do
    package=$assets/tsunagi-freebsd-$arch-${tag#v}.pkg
    abi=FreeBSD:15:$arch
    version=$(pkg query -F "$package" '%v')
    test "$(pkg query -F "$package" '%n %q')" = "tsunagi $abi"
    test "$version" = "$(echo "${tag#v}" | tr -d '-')"
    dest=$abi/$channel
    status=$(curl -sS --retry 3 -o "$tmp/current.pkg" -w '%{http_code}' "$base/$dest/data.pkg")
    case "$status" in
        200)
            tar -xOf "$tmp/current.pkg" data > "$tmp/current.json"
            old=$(jq -er --arg abi "$abi" '.packages | select(length == 1) | .[0] | select(.name == "tsunagi" and .abi == $abi) | .version' "$tmp/current.json")
            case "$(pkg version -t "$version" "$old")" in
                '<') echo "Keeping newer $dest catalogue ($old > $version)" >&2; continue ;;
                '=') path=$(jq -er '.packages[0].path' "$tmp/current.json")
                     test "$path" = "All/tsunagi-$version-$(sha256 -q "$package").pkg" || {
                         echo "Published $abi $version has different contents" >&2; exit 1;
                     }
                     echo "Already published $dest $version with matching SHA-256" >&2
                     continue ;;
            esac ;;
        404) ;; # First publication for this ABI/channel.
        *) echo "Reading $dest/data.pkg returned HTTP $status" >&2; exit 1 ;;
    esac
    sh "$here/build-repo.sh" "$package" "$key" "$here/tsunagi.pub" "$output/$dest"
done
