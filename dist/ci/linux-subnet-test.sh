#!/usr/bin/env bash
# Only the test executes with root privileges inside the disposable guest.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cargo test --locked -p tsunagi-core --lib --features tun-device --no-run \
    --message-format=json-render-diagnostics > "$work/kernel.json"
binary=$(jq -ers '[.[] | select(.reason=="compiler-artifact" and .profile.test and .target.name=="tsunagi" and .executable!=null) | .executable] | select(length==1) | .[0]' "$work/kernel.json")
"$binary" --ignored --exact "${TEST_NAME:?missing subnet test name}" --list | grep -Fx "$TEST_NAME: test"

# /boot and /lib/modules come from the job image, independently of the VM
# running Docker. Noble may have several kernel revisions during an upgrade.
kernel=$(find /boot -maxdepth 1 -type f -name 'vmlinuz-*-generic' | sort -V | tail -n 1)
[[ -r "$kernel" && -r "/lib/modules/${kernel##*/vmlinuz-}/modules.dep" ]] || {
    echo "Install a readable Ubuntu generic kernel and matching modules in the runner image" >&2
    exit 1
}
mkdir "$work/guest"
install -m 755 "$binary" "$work/guest/subnet-test"
printf -v guest 'set -eu\ninstall -d -m 700 /run/user/0\nexport XDG_RUNTIME_DIR=/run/user/0\nexec /mnt/subnet-test --ignored --exact %q --nocapture' "$TEST_NAME"

# /mnt is read-only. Noble's virtme-init mounts /run and /tmp as tmpfs and
# propagates the process exit code. Regular log files also work on pipe-only CI.
status=0
timeout --kill-after=10s 5m virtme-run --kimg "$kernel" --disable-kvm --force-9p \
    --no-virtme-ng-init --memory 1G --cpus 2 --rodir "/mnt=$work/guest" \
    --script-sh "$guest" </dev/null >"$work/stdout" 2>"$work/stderr" || status=$?
cat "$work/stdout"
cat "$work/stderr" >&2
exit "$status"
