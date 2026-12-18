# Renshi preview handoff

Read `AGENTS.md` first. The preview shares one Windows Immich library with
the signed Android companion. The local proof of concept uses a pinned
Iroh connection with a phone-side loopback proxy.

## Verified on Windows and Pixel

The FUTO Backup migration file URL patch in `76abce7` is applied in the
running Windows bundle. The API remained available beyond the earlier
worker failure and came back after a tray restart. The browser opened
Photos and the Pixel reconnected without copying a new address.

Two desktop seed IDs reached the Pixel database. The Android share action
uploaded one test image. With only `Pictures/RenshiTest` selected, Android
background backup picked up two more files. All three SHA-256 checks matched
the Windows originals. A read-only count returned five active assets, five
thumbnails and five previews. Do not select personal albums on the user's behalf.

The Android launcher shows **Renshi Preview**. A force-stop and cold start
restored Photos without pairing again. The Pixel's Backup screen retained
**RenshiTest**, backup enabled, 3 total, 3 backed up and 0 remaining.
To repeat with one new photo, copy it into `Pictures/RenshiTest` on the
phone or use **Share → Upload to Renshi Preview** for a manual upload.
Reopen the app after a force-stop before testing background uploads.

## Troubleshooting with the VPN active

The preview still uses its own pinned Iroh connection. Mesh membership
and a cached timeline alone do not prove that the local API works.
Check the phone's loopback ping below, then check Backup and its remainder.
Keep the original desktop address list, including any relay addresses.

On Pixel, starting the VPN before opening the loopback socket sometimes
made socket creation fail with `EPERM` even after Iroh authentication.
The host now reserves the listener before agent startup and keeps it
through reconnects. Requests are forwarded only after authentication.
If ping succeeds but uploads remain queued, check the VPN's
`NET_CAPABILITY_NOT_METERED` against its physical upstream. On Android
10 and later the VPN inherits upstream metering via `setMetered(false)`.
Never override the user's mobile upload preference to work around this.

Update the Windows tray, Android Preview host and Renshi companion together.
The v2 preview binds the client to a stable library ID. The VPN APK is
optional. If installed, update it as well for silent checks of existing
consent. Verify **Settings → Tsunagi** on both phone and Windows.
After a tray restart, open a fresh tab with **Open Immich** to see and
change the profile and media folders in that desktop session. See
`docs/renshi-windows.md` before moving a library. Only test moves with
disposable data unless the owner explicitly confirms a real move.

## Source and build paths

- Windows build and installer instructions live in `docs/renshi-windows.md`,
  `scripts/renshi-windows/` and `dist/windows/`.
- The supervisor and login adapter live in `crates/tsunagi-renshi/`.
  The tray panel is `crates/tsunagi-tray/src/renshi.rs`.
- The demo bridge is in `crates/tsunagi-renshi-link/`. Shared device
  invitations use `crates/tsunagi-ui/src/pairing.rs`.
- Android sources are in `crates/tsunagi-android/`, `android/app/`,
  `android/vpn/`, `android/airs/` and `android/renshi/`.
  See `android/renshi/README.md` for the pinned Flutter build.

## Original Windows workspace

These local files are disposable and may be absent from another clone.
Rebuild from the tracked sources above if needed.

- `target/renshi-preview/Start-Renshi.cmd` is the local shortcut for
  `scripts/renshi-windows/start-preview.ps1`. Its two public IDs and the
  local database helper are specific to this machine. Launch only one tray.
  `target/renshi/check-preview.ps1` returns database counts on this machine.
- The bundle is `target/renshi/bundle/`. The installer is under
  `target/renshi/setup/`. The four signed Preview APKs are in
  `target/renshi-preview/apk/` and `target/renshi-preview/Tsunagi-Preview-Android-arm64.zip`.
  The two-APK preview without VPN or Airs is
  `target/renshi-preview/Renshi-Preview-Android-arm64.zip`.
- The isolated tray and agent run from `target/renshi-preview/`.
  Check existing processes before launching. Preserve the installed Windows
  service and release Android app. The preview agent uses `agent.sock`,
  `state` and `cache` under `%LOCALAPPDATA%/tsunagi/renshi-preview/` via
  `TSUNAGI_CONTROL_SOCKET`, `TSUNAGI_STATE_DIR` and `TSUNAGI_CACHE_DIR`.
  Get the active profile with the preview agent's `profile list`.
- The local PowerShell 7 helper `target/renshi/preview-db.ps1` provides
  `Start-RenshiPreviewDatabase` for the dedicated test database. Set
  `RENSHI_DB_URL_<profile>` only on the tray's ProcessStartInfo, remove the
  generic variable and run `tsunagi-tray.exe --open`. Keep credentials out
  of logs and Git. Only one server should use this database.
- Select the Pixel explicitly using `adb devices -l`. Read the public
  `RENSHI_PREVIEW_PEER` with `adb -s SERIAL shell run-as cy.hexor.tsunagi.preview cat no_backup/renshi-device`.
  Set `RENSHI_PREVIEW_FILE` to the absolute path of `target/renshi-preview/host.json`.
  For initial setup wait for a fresh file, then copy only that public
  address via ADB into the host's private `no_backup/renshi-host.json`.
  Restart the preview host `cy.hexor.tsunagi.preview/cy.hexor.tsunagi.MainActivity`
  and open `cy.hexor.tsunagi.preview.renshi/app.alextran.immich.MainActivity`.
  Verify `GET http://127.0.0.1:28163/api/server/ping` on the phone.
  The pin is temporary for this demo. The tray keeps the per-profile key
  across restarts. Repeat the initial copy if the public identity changes.
