# Source from Bash. Check both package families before the first upload.
release_packages() {
  local dir=$1 file
  local -a debs=() archives=()
  for file in "$dir"/*.deb; do
    [[ ! -f "$file" ]] || debs+=("$file")
  done
  for file in "$dir"/*.pkg.tar.zst "$dir"/*.pkg.tar.xz; do
    [[ ! -f "$file" ]] || archives+=("$file")
  done
  release_files=()
  if (( ${#debs[@]} == 0 || ${#archives[@]} == 0 )); then
    echo "Expected Debian and pacman release packages in $dir" >&2
    return 1
  fi
  release_files=("${debs[@]}" "${archives[@]}")
}
