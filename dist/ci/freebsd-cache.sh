#!/usr/bin/env bash
# The jail disappears after one job. Gitea's artifact store already persists on disk.
set -euo pipefail
case "${1:?restore or pack}" in
    pack)
        mkdir -p "$CARGO_HOME/registry/cache" "$CARGO_HOME/registry/index" "$SCCACHE_DIR"
        tar -cf compiler-cache.tar -C "$(dirname "$SCCACHE_DIR")" tsunagi-sccache \
            -C "$(dirname "$CARGO_HOME")" tsunagi-cargo/registry/cache tsunagi-cargo/registry/index
        exit ;;
    restore) ;;
    *) exit 2 ;;
esac

# A cache snapshot is immutable for a compiler, lockfile, SDK recipe and architecture.
digest=$({ rustc -vV; sccache --version; git hash-object Cargo.lock dist/freebsd/build-for-ci.sh \
    dist/freebsd/target-clang{,xx}.sh dist/freebsd/target.cmake; } | sha256 -q)
name="freebsd-compiler-v1-${ARCH:?}-$digest"
echo "name=$name" >> "$GITHUB_OUTPUT"
api="$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/actions"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
get() { curl --fail --silent --show-error --location --retry 2 --connect-timeout 10 --max-time 180 \
    --header "Authorization: token $CACHE_TOKEN" "$@"; }

restore() {
    local id run
    get "$api/artifacts?name=$name" -o "$scratch/list" || return 1
    jq -r --arg name "$name" '.artifacts[] | select(.name == $name and (.expired | not)) |
        [.id, .workflow_run.id] | @tsv' "$scratch/list" > "$scratch/ids" || return 1
    while read -r id run; do
        [[ $id =~ ^[0-9]+$ && $run =~ ^[0-9]+$ && $run != "$GITHUB_RUN_ID" ]] || continue
        # The name alone could also match an artifact uploaded from another branch.
        get "$api/runs/$run" -o "$scratch/run" || continue
        jq -e '.event == "push" and
            (.path | test("^release[.]yml@refs/tags/v[0-9]+[.][0-9]+[.][0-9]+(-(alpha|beta|rc)[.]?[0-9]+)?$"))' \
            "$scratch/run" >/dev/null || continue
        get "$api/artifacts/$id/zip" -o "$scratch/cache.zip" || continue
        tar -xOf "$scratch/cache.zip" compiler-cache.tar | tar -xf - -C "$scratch" || return 1
        mkdir -p "$CARGO_HOME/registry" || return 1
        mv "$scratch/tsunagi-sccache" "$SCCACHE_DIR" || return 1
        mv "$scratch/tsunagi-cargo/registry/"{index,cache} "$CARGO_HOME/registry/" || return 1
        return 0
    done < "$scratch/ids"
    return 1
}
if restore; then
    echo "Restored $name"
    echo 'hit=true' >> "$GITHUB_OUTPUT"
else
    echo "Cold build for $name"
fi
