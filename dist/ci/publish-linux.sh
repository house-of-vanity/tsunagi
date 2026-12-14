#!/usr/bin/env bash
# Upload only the origin's checked package set to the existing repositories.
set -euo pipefail
export OA_SERVER=https://repo.hexor.cy
APT_SUITE=resolute
source dist/release-packages.sh
release_packages "${1:?checked asset directory}"
auth=(-H "Authorization: Bearer ${OA_TOKEN:?missing OpenArtifact deploy token}")
for file in "${release_files[@]}"; do
  name=${file##*/}
  case "$name" in
    *.deb)
      arch=$(dpkg-deb -f "$file" Architecture)
      status=$(curl -sS -o "/dev/null" -w '%{http_code}' \
        "${auth[@]}" -F "file=@$file" -F "distribution=$APT_SUITE" -F component=main \
        "$OA_SERVER/api/v1/repositories/hexor-apt/debs")
      ;;
    *.pkg.tar.zst|*.pkg.tar.xz)
      # Release asset names omit the epoch. OpenArtifact matches the
      # upload path against the full version recorded in .PKGINFO.
      pkginfo=$(tar -xOf "$file" .PKGINFO)
      pkg=$(sed -n 's/^pkgname = //p' <<< "$pkginfo")
      version=$(sed -n 's/^pkgver = //p' <<< "$pkginfo")
      arch=$(sed -n 's/^arch = //p' <<< "$pkginfo")
      : "${pkg:?missing pkgname}" "${version:?missing pkgver}" "${arch:?missing arch}"
      url="$OA_SERVER/repos/hexor-pacman/os/$arch/$pkg-$version-$arch.pkg.tar.${file##*.}"
      status=$(curl -sS -o "/dev/null" -w '%{http_code}' \
        "${auth[@]}" -T "$file" "$url")
      ;;
  esac
  case "$status" in
    2??) echo "Published $name" ;;
    409)
      # An immutable version may already exist after a partial run.
      digest=$(sha256sum "$file" | cut -d ' ' -f1)
      if [[ "$name" == *.deb ]]; then
        index="$OA_SERVER/repos/hexor-apt/dists/$APT_SUITE/main/binary-$arch/Packages"
        curl -fsS "${auth[@]}" "$index" | grep -Fx "SHA256: $digest" >/dev/null || {
          echo "Existing $name has different contents or is outside $APT_SUITE" >&2
          exit 1
        }
      else
        remote=$(curl -fsS "${auth[@]}" "$url" | sha256sum | cut -d ' ' -f1)
        [[ "$remote" == "$digest" ]] || { echo "Different bytes for $name"; exit 1; }
      fi
      echo "Already published with matching SHA-256: $name"
      ;;
    *) echo "Upload of $name returned HTTP $status" >&2; exit 1 ;;
  esac
done
