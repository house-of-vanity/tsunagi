# Tsunagi on FreeBSD

## Install and update with pkg

On FreeBSD 15.1 amd64 or arm64, run the following as root after the first
package release. One configuration covers both architectures. Fetch the
public key and verify its SHA-256 before installing it.

```sh
set -e
key=$(mktemp)
fetch -o "$key" https://repo.hexor.cy/repos/raw/hexor-freebsd/tsunagi.pub
test "$(sha256 -q "$key")" = 6c681dd0bf194cfcd9f0f7f86c52981770155956d3fb7b84415e6ebae3fc110a
install -d /usr/local/etc/pkg/keys /usr/local/etc/pkg/repos
install -m 644 "$key" /usr/local/etc/pkg/keys/tsunagi.pub
rm "$key"
cat > /usr/local/etc/pkg/repos/Tsunagi.conf <<'EOF'
Tsunagi: {
  url: "https://repo.hexor.cy/repos/raw/hexor-freebsd/${ABI}/latest",
  signature_type: "pubkey",
  pubkey: "/usr/local/etc/pkg/keys/tsunagi.pub"
}
EOF
pkg update -r Tsunagi
pkg install -r Tsunagi tsunagi
sysrc tsunagi_enable=YES
service tsunagi start
tsng status
```

For later releases, run `pkg upgrade tsunagi` and `service tsunagi restart`.
Identity and network membership stay in the state directory. To opt into
prerelease tags, replace `latest` with `testing` in the URL and run
`pkg update -f -r Tsunagi`. Each channel appears on its first publication.

The GitHub release also provides a standalone `.pkg` for `pkg add ./FILE.pkg`
and a tarball. To install the tarball manually, unpack it and run the
following as root from the extracted directory:

```sh
install -m 755 tsng /usr/local/bin/tsng
install -m 755 tsunagi /usr/local/etc/rc.d/tsunagi
sysrc tsunagi_enable=YES
service tsunagi start
```

The service uses `/var/db/tsunagi/state.sqlite` for identity and network
configuration, `/var/cache/tsunagi/cache.sqlite` for disposable data, and
`/var/run/tsunagi/agent.sock` for local control. The default control socket
requires root. The service logs through syslog. Set `tsunagi_flags` in
`rc.conf` to pass options to `tsng up`. For a separate agent, pass its own
`--state-dir` and `--cache-dir` to both the agent and CLI. Its socket is
derived from its state directory. An explicit `--control-socket` overrides it.

The kernel must expose `tun(4)`. On a system that builds it as a module, load
`if_tuntap` before starting the service. A forced termination can leave a TUN clone
and PF rules behind. A normal service stop releases the clone and clears
its anchors.

## PF and exit offers

Enable PF and place these hooks in the corresponding translation and filter
sections of your active PF ruleset. Evaluate the filter anchors before any
applicable terminating rules.

```pf
nat-anchor "tsunagi-exit/*"

anchor "tsunagi-broadcast/*"
anchor "tsunagi-exit/*"
```

Set `gateway_enable="YES"` in `rc.conf` if this machine will offer an exit.
The agent checks `net.inet.ip.forwarding` before advertising the offer.
Enable or withdraw the offer with `tsng network exit-node NETWORK on|off`.
Use `tsng status` to inspect the installed rules and forwarding state.

## Using an exit node

Applications in the default routing table (FIB 0) can select a member with
`tsng exit-node -n NETWORK MEMBER`. Run the agent in a separate FIB with a
working underlay default route. Carrier sockets inherit this FIB, including
new peers learned after activation. The same machine can offer an exit and
use a different member for its own traffic. Hosts that only offer an exit or
use ordinary mesh connectivity can run in FIB 0.

For example, on a host with a static uplink `vtnet0` on `192.0.2.0/24`,
gateway `192.0.2.1` and an unused FIB 1, adapt these settings to the
actual connected subnet, gateway and interface. Keep the configured FIB
count if the host already has multiple routing tables. Set `net.fibs="2"` in
`/boot/loader.conf` when adding a second FIB, then configure `rc.conf`.

```sh
sysrc static_routes+=" tsng_uplink"
sysrc route_tsng_uplink="-net 192.0.2.0/24 -interface vtnet0 -fib 1"
sysrc defaultrouter_fib1=192.0.2.1
sysrc tsunagi_fib=1
```

For exit clients, set the following in `/etc/sysctl.conf` and apply them to
FIB 0. The synchronous lookups make a newly installed split route effective
for packets as soon as the routing command succeeds. On FreeBSD 15.1 we
observed an accelerated table still sending traffic to the physical uplink
while `route get` already reported the TUN. The agent checks both settings
before accepting an exit selection.

```conf
net.route.algo.inet.algo=radix4
net.route.algo.inet6.algo=radix6
```

```sh
setfib 0 sysctl net.route.algo.inet.algo=radix4 net.route.algo.inet6.algo=radix6
```

FreeBSD's routing service installs the configured routes at boot, including
loopback in the additional FIB. To activate this example on a running host
with one FIB, add the routes before restarting the service.

```sh
sysctl net.fibs=2
route add -inet 127.0.0.1 -interface lo0 -fib 1
route add -inet6 ::1 -interface lo0 -fib 1
route add -inet 192.0.2.0/24 -interface vtnet0 -fib 1
route add -inet default 192.0.2.1 -fib 1
setfib 1 route -n get -inet default
service tsunagi restart
```

Include any additional underlay routes or IPv6 gateways your carrier sockets
need in that FIB. Using an exit installs two IPv4 /1 routes and two IPv6 /1
routes on the TUN in FIB 0. More specific LAN and mesh routes keep precedence.
The exit carries IPv4. IPv6 internet traffic captured by the split routes is
discarded. The routes stay in place if the peer goes offline. Use
`tsng exit-node -n NETWORK off` to restore ordinary internet routing.

## Building locally

```sh
pkg install git rust cmake pkgconf ca_root_nss
cargo build --locked --release -p tsunagi --bin tsng
cargo test --locked -p tsunagi -p tsunagi-core -p tsunagi-runtime -p tsunagi-wg-quic --all-targets
```

After installing the service, run `sh dist/freebsd/test-service.sh` as root
on a disposable host with the service stopped. It checks the default SQLite
and socket paths, privilege report and clean shutdown.

On an isolated FreeBSD guest, run the TUN lifecycle and IPv4/IPv6 packet test
as root with:

```sh
cargo test --locked -p tsunagi-core --features tun-device --lib \
    clone_reconciles_ipv4_and_ipv6_and_closes_before_destroy -- --ignored
```

With PF enabled and the hooks above loaded, the ignored
`pf_installs_and_clears_generated_rules` test in the same core test binary
installs and clears real PF rules. To check route conflicts and rollback,
run `client_routes_preserve_foreign_routes_and_undo_partial_installation`
in an isolated VNET under `setfib 1`, with `TSUNAGI_TEST_TUN` and
`TSUNAGI_TEST_SOURCE` set to an open, up test clone and its IPv4 address. Use the synchronous
FIB 0 settings above. Both tests
require root.

From a Mac with Xcode Command Line Tools, Rustup and CMake installed, use
`sh dist/freebsd/cross-build-macos.sh arm64` or
`sh dist/freebsd/cross-build-macos.sh amd64`. The script downloads the matching
FreeBSD 15.1 base sysroot and links the CLI with LLVM. Run the resulting
binary and the kernel tests on FreeBSD.

The release workflow runs on the Gitea `freebsd-x64` runner. It uses FreeBSD's
Clang, LLD and archiver, rustup with a stable host toolchain, CMake, pkgconf,
libclang, curl and pkg. The runner needs Git and Node for Actions and bash,
jq and OpenSSL for repository publication. It caches the two verified 15.1
SDKs and Cargo outputs in its private `/var/tmp/tsunagi-release-<uid>` directory.
The ARM64 build uses the same amd64 CPU and an ARM64 sysroot. Before upload,
both builds check the ELF machine and the ABI in the package manifest.

The `linux-x64` runner builds the three musl CLIs and native glibc tray. Its
build environment needs Rust, CMake, libclang, GTK 3, Ayatana AppIndicator,
dpkg-dev, bsdtar, zstd, jq, curl and Python 3. Linux CI also uses Docker for
the Arch packaging fixture and iproute2 and sudo for isolated network tests.

On a version tag, Gitea stages all 15 Linux and FreeBSD assets in a single
tar attachment with the commit ID and SHA-256 manifest. The mirror verifies
this attachment and adds the individual files to the GitHub release alongside
Windows, macOS and Android. A rerun of Gitea publication reuses the staged
bytes. GitHub's publish job can be retried if the origin was unavailable.

Enable Actions for `ab/tsunagi` on Gitea and allow the staging job's built-in
repository token to write releases. Add two repository Actions secrets:

- `OPENARTIFACT_DEPLOY_TOKEN` is a deploy token of the `gitea-tsunagi-release`
  OpenArtifact service account. Its access targets are managed in homelab.
- `FREEBSD_PKG_SIGNING_KEY` is the existing PEM private key whose public half
  is checked into this directory as `tsunagi.pub`.

## Split DNS

Tsunagi registers each active mesh suffix as a stub zone in FreeBSD's
base-system `local_unbound`. The host must already use that resolver. In the
resolver's `server:` configuration, set `do-not-query-localhost: no` so it can
reach the authoritative Tsunagi DNS listener on loopback. Keep the resolver's
control interface local and accessible to the Tsunagi service. After changing
the resolver configuration, validate it with `service local_unbound configtest`
and reload it.

Tsunagi leaves existing local zones and delegations in place. It removes its
runtime stubs when networks leave or DNS stops, flushes cached answers for
each suffix when its stub changes, and restores active stubs after an
Unbound reload. If Tsunagi is killed and leaves stale stubs behind, reloading
local-unbound clears its dynamic entries. Use
`local-unbound-control list_stubs` to inspect the active mesh suffixes.
