# Tsunagi on FreeBSD

The archive contains the terminal client and daemon for FreeBSD 15.1 or later.
As root, install the binary and the service script with:

```sh
install -m 755 tsng /usr/local/bin/tsng
install -m 755 tsunagi /usr/local/etc/rc.d/tsunagi
sysrc tsunagi_enable=YES
service tsunagi start
tsng status
```

The service uses `/var/db/tsunagi/state.sqlite` for identity and network
configuration, `/var/cache/tsunagi/cache.sqlite` for disposable data, and
`/var/run/tsunagi/agent.sock` for local control. The default control socket
requires root. The service logs through syslog.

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
The initial FreeBSD backend supports offering an IPv4 exit. Selecting an
upstream exit on FreeBSD is pending.

## Building locally

```sh
pkg install git rust cmake pkgconf ca_root_nss
cargo build --locked --release -p tsunagi --bin tsng
cargo test --locked -p tsunagi -p tsunagi-core -p tsunagi-runtime -p tsunagi-wg-quic --all-targets
```

On an isolated FreeBSD guest, run the TUN lifecycle test as root with:

```sh
cargo test --locked -p tsunagi-core --features tun-device --lib \
    clone_reconciles_ipv4_and_ipv6_and_closes_before_destroy -- --ignored
```

From a Mac with Xcode Command Line Tools, Rustup and CMake installed, use
`sh dist/freebsd/cross-build-macos.sh arm64` or
`sh dist/freebsd/cross-build-macos.sh amd64`. The script downloads the matching
FreeBSD 15.1 base sysroot and links the CLI with LLVM. Run the resulting
binary and the kernel tests on FreeBSD.

## Split DNS

Tsunagi registers each active mesh suffix as a stub zone in FreeBSD's
base-system `local_unbound`. The host must already use that resolver. In the
resolver's `server:` configuration, set `do-not-query-localhost: no` so it can
reach the authoritative Tsunagi DNS listener on loopback. Keep the resolver's
control interface local and accessible to the Tsunagi service. After changing
the resolver configuration, validate it with `service local_unbound configtest`
and reload it.

Tsunagi leaves existing local zones and delegations in place. It removes its
runtime stubs when networks leave or DNS stops and restores them after an
Unbound reload. If Tsunagi is killed and leaves stale stubs behind, reloading
local-unbound clears its dynamic entries. Use
`local-unbound-control list_stubs` to inspect the active mesh suffixes.
