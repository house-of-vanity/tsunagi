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
and reports a non-maintenance configuration with registration closed. The
bundle must include the adapter applied by `node immich/prepare.mjs <bundle>`.
The supervisor generates a new 256-bit secret each time it launches the bundle.
Each local sign-in request binds an HMAC to the profile, port, time, operation
and a random nonce. The encrypted reply contains a 30-second single-use
browser ticket or a separate mobile session. The browser redeems its ticket
from the fragment and receives regular Immich session cookies. Renshi creates
only a passwordless, non-administrator account for the configured profile.
Existing password accounts and privileged users cannot be adopted.

The opt-in phone preview requires a paired Android endpoint ID in
`RENSHI_PREVIEW_PEER` and a filename in `RENSHI_PREVIEW_FILE` for the
public return address. The preview transport stops when the bundle stops.
The private preview transport key stays in the profile's `preview.key`
outside the media directory. Never share it. The bridge prefers UDP port
28164 across restarts and falls back to a dynamic port if necessary.
After the first public address exchange, the phone can reconnect to the
same identity directly or via an available relay. Immich sessions keep
their normal expiry and revocation behavior.
For a local demo, `RENSHI_DEMO_SEED_DIR` can point at a directory containing
exactly two PNG, JPEG or WebP files up to 16 MiB each. The explicitly selected
files are submitted to Immich's normal asset API on startup. Unset the variable
after the demonstration.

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
Run `node --test immich/login.test.mjs` from this crate for the login and
local upload checks.

```powershell
$env:RENSHI_TEST_NODE = (Get-Command node.exe).Source
cargo test --locked -p tsunagi-renshi -- --include-ignored
```
