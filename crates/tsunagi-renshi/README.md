# Renshi (連詩)

The optional Windows library runs in the logged-in user's session. Install
the complete local bundle under `renshi` next to `tsunagi-tray.exe`. The tray
reads `manifest.json` with `ref`, a 40-character hexadecimal `commit` and
`entry` equal to `launch.cjs`. Its UI shows the upstream ref.

Provide a dedicated, existing PostgreSQL database through the tray process
environment. `RENSHI_DB_URL` is a PostgreSQL connection URI pinned on first
use to one profile. Use `RENSHI_DB_URL_<profile>` for another profile, with
the 64 lowercase hex characters of the public profile key and a different
database for each profile. The scoped variable takes precedence. Restart
the tray after changing its environment. Keep these URLs out of arguments,
logs, setup manifests and source control.

The tray starts the bundle when it can reach the agent and VPN is enabled.
The first launch for an empty VPN configuration requests a normal network
named `renshi-xxxx` with four random hex digits and an independently generated
secret. Existing networks, including paused ones, are left alone. **Pair
device** uses Tsunagi's existing device-group invitation and approval flow.

**Open Immich** becomes available after the local web API responds to ping
and reports a non-maintenance configuration with registration closed. This
checks API readiness only. Immich authentication remains in effect. The
supervisor neither creates an administrator nor issues user sessions. Serving
the local API to a phone requires a separately authenticated transport bridge.

Closing the manager window leaves the persistent tray running. **Stop**
pauses the library for the active profile across tray restarts. On profile
switch, loss of the agent or VPN deactivation the tray stops the bundle.
A per-user lock in `%LOCALAPPDATA%\tsunagi\renshi` prevents multiple
supervisors. Each profile gets a separate subdirectory named by its public
key. The tile reads optional download progress from `models-progress.json`
in that directory, with `model`, integer `percent` and `bytes_per_second`.

## Local tests

Run `cargo test --locked -p tsunagi-renshi` and
`cargo test --locked -p tsunagi-tray renshi`. The opt-in Windows process
test copies an existing standalone Node executable into a temporary directory
and exercises stdin startup, HTTP probing and shutdown with a test server.

```powershell
$env:RENSHI_TEST_NODE = (Get-Command node.exe).Source
cargo test --locked -p tsunagi-renshi -- --include-ignored
```
