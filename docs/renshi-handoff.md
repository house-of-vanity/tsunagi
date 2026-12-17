# Renshi preview handoff

Read `AGENTS.md` first. The last implementation commit at handoff was
`ffc0a02` on local `master`. The objective is a shared Windows and Pixel
photo timeline with a new camera photo appearing in the desktop library.

## Resume at the Windows API failure

The Windows Immich v4.0.0-rc.0 API starts listening, then its worker exits
with code 1. The FUTO Backup / Yucca migration first reports
`ERR_UNSUPPORTED_ESM_URL_SCHEME`. About ten seconds after startup a backup
query reports PostgreSQL `42P01` (missing relation). Inspect the migration
provider, migration files, schema and the optional backup worker. A previous
FUTO file URL rewrite alone left the missing relation error and was reverted.
Preserve the test database and Immich authentication. Apply a tested fix in
`scripts/renshi-windows/`, rebuild the bundle and verify sustained uptime.

Two seed photos were uploaded through the API, their hashes matched and
thumbnails were generated. The Pixel received a pong through Iroh before
the worker stopped. Timeline display and camera backup remain unverified.
Leave selection of personal camera folders and Android permissions to the user.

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

- The original failure trace and filtered diagnostic launcher are
  `target/renshi/service-events.txt` and `target/renshi/diag-preview.cjs`.
- The bundle is `target/renshi/bundle/`. The installer is under
  `target/renshi/setup/`. The four signed Preview APKs are in
  `target/renshi-preview/apk/` and `target/renshi-preview/Tsunagi-Preview-Android-arm64.zip`.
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
  After each server restart wait for a fresh file, then copy only that public
  address via ADB into the host's private `no_backup/renshi-host.json`.
  Restart the preview host `cy.hexor.tsunagi.preview/cy.hexor.tsunagi.MainActivity`
  and open `cy.hexor.tsunagi.preview.renshi/app.alextran.immich.MainActivity`.
  Verify `GET http://127.0.0.1:28163/api/server/ping` on the phone.
  This out-of-band pin is temporary for the demo.
