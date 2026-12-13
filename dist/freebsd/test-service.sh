#!/bin/sh
# Run as root on a disposable FreeBSD host after installing the binary and rc.d script.
set -eu
service tsunagi onestart
trap 'service tsunagi onestop >/dev/null 2>&1 || true' EXIT
attempt=0
until [ -S /var/run/tsunagi/agent.sock ] &&
    status=$(tsng status) &&
    echo "$status" | grep -q "reachable at /var/run/tsunagi/agent.sock"; do
    service tsunagi onestatus >/dev/null
    attempt=$((attempt + 1))
    [ "$attempt" -lt 30 ] || exit 1
    sleep 1
done
echo "$status" | grep -q "running as root"
for dir in /var/db/tsunagi /var/cache/tsunagi /var/run/tsunagi; do
    test "$(stat -f '%Su:%Lp' "$dir")" = root:700
done
for path in /var/db/tsunagi/state.sqlite /var/cache/tsunagi/cache.sqlite /var/run/tsunagi/agent.sock; do
    test "$(stat -f '%Su:%Lp' "$path")" = root:600
done
service tsunagi onestop
trap - EXIT
test ! -S /var/run/tsunagi/agent.sock
if service tsunagi onestatus; then exit 1; fi
