# Renshi on Windows x64

The tray runs this profile's library independently of the VPN plugin.
Open **Renshi → Open Immich** in the tray, then **Settings → Tsunagi**.
Choose **Change folder** next to **Photos and videos** or **Renshi profile**.
Select an empty private folder on a local disk with enough room for a full
copy. Windows asks for confirmation with both paths. Cancelling leaves the
running library alone. Keep the tray running while it pauses the server,
copies and verifies the files, switches folders and restarts the server.

The media folder contains originals under `upload`, previews, transcodes and
other Immich storage. The profile includes private keys, models, the local
queue and the media folder unless it was moved separately. External
PostgreSQL stays where it is. Never share the profile directory.

The desktop ticket exchange supplies a proof bound to the session cookie,
profile and local port. Normal Immich authorization is also required. The
browser can request a native picker for one of two roles. It never supplies
a path. The mobile session never receives Windows paths.

The tray releases the worker job before the next bootstrap processes the
confirmed request. Windows directory junctions keep paths in PostgreSQL
and pending jobs stable. Do not remove the junctions under the original
profile. The settings page resolves them to show actual disk locations.
After a crash during the switch, startup restores a missing original from
its `.renshi-previous` sibling. A failed or interrupted copy can leave
partial files in the destination. Check both locations before retrying,
and choose an empty folder. Changed files left behind during cleanup are
never deleted recursively.

The optional photo component lives below the tray in the Inno Setup component tree.
Its files go under `{app}\renshi`. The tray owns a single process tree per active
profile. The desktop agent retains its usual service lifetime.

## External photo folders

In the desktop tab opened from the tray, choose **Settings → Tsunagi →
External libraries → Add external folder**. Select a writable folder on a
local or removable drive. Choose the folder containing photos, not a drive
root. Confirm the location in Windows. The folder name becomes its library
label. Independent folders on the same drive have separate identities.
Nested sources and folders overlapping Renshi storage are rejected.

Renshi creates `.renshi/volume.json` and `.renshi/index.sqlite` inside the
selected folder. Keep these files with the photos. The index stores relative
names, sizes and modification times. It cannot replace the central PostgreSQL
catalog or restore face data by itself. Keep a backup of the profile's
adjacent `<profile>.sources` directory as well. This contains the local
registry and stable Windows directory junctions. Exclude junction targets
from recursive backups of the registry.

One Immich library worker checks known locations about every ten seconds.
It can rediscover the same marker and filesystem device at the same relative
path under a different drive letter. If the folder itself moved, reselect
it after the previous location goes offline. Use **Scan** to pick up new
files between automatic scans. A completed directory scan can still have
pending preview, metadata or machine learning jobs. Keep the disk connected
until those finish for the first import.

The managed scan skips dot-prefixed entries and links, submits new and
changed photos to Immich and never interprets missing files as deletions.
Moving a file within the archive leaves its old catalog entry offline.
Metadata edits stay in Immich. The managed worker blocks sidecar writes
and removal of original files. The ordinary Immich scanner still handles
unmanaged libraries.

External grid images use a WebP thumbnail at quality 40, up to 96 pixels
on the long edge, plus the normal ThumbHash. Unavailable images keep their
library label. Hover on web or touch and hold on Android to see the tiny
image without blur. Asset availability requests are limited to 128 IDs
per batch and scoped to the signed-in owner's timeline and archive.
The desktop server must be reachable for current availability.

The 512 MiB soft limit applies to generated, unedited large previews only.
Once a minute the worker considers up to 512 least recently used previews.
Pending ML jobs keep their inputs. Encoded videos, edits, faces and the
permanent micro images are separate. A missing preview falls back to the
thumbnail and can be regenerated when its original is online.

Run the optional Windows check with the bundled Node runtime. It exercises
the compiled library scanner and native codec with a synthetic frame and
temporary folders. Database and queue sinks are local to the test.

```powershell
target/renshi/bundle/node.exe scripts/renshi-windows/test-external.mjs target/renshi/bundle
```

## Building

Use a local checkout of Immich with tag `v4.0.0-rc.0` at commit
`a703878dd77033f004c065951ab13622e35190bf`. The script takes a Git archive of
that commit, so local edits in the checkout stay separate. Use Windows x64,
PowerShell 7.2+, Git, curl, tar, the MSVC Rust toolchain and Visual Studio C++
build tools. Use a short, unused directory on NTFS and allow space for the
upstream package stores and intermediate builds.

```powershell
pwsh -NoProfile -File scripts/renshi-windows/build.ps1 -Immich ..\immich -Directory C:\build\renshi
```

The script downloads build tools into the staging area. It uses the official
mise tasks for the SDK, core plugin, web and server. The pinned Windows overlay
adds the MSVC N-API target, links libvips, builds the missing walkrs binary,
accepts Windows absolute paths and imports migrations via file URLs. The
authentication overlay lives in `crates/tsunagi-renshi/immich`. The CPU service
uses Uvicorn directly, a Windows file lock and the portable CPython distribution.
GeoNames publishes rolling data. The build prints the SHA-256 of each input.

Build the installer in an empty output directory using the existing script.
Supply a binary directory containing the matching `tsng.exe` and
`tsunagi-tray.exe`. Omitting `-RenshiDirectory` keeps the standard installer.

```powershell
pwsh -NoProfile -File C:\src\tsunagi\dist\windows\build-setup.ps1 -Version 2.0.1 -BinaryDirectory C:\src\tsunagi\target\release -RenshiDirectory C:\build\renshi\bundle
```

The package includes the web UI, Node, server and plugins, Windows Redis,
FFmpeg, libvips, GeoNames and Natural Earth data, Python and CPU dependencies.
Keep the corresponding upstream sources, license notices, build scripts and
overlays with any distribution. The output is a development build. Review
redistribution of each dependency before publishing it.

## Runtime

Set `RENSHI_DB_URL_<64-hex-profile>` in the tray process environment to a
private PostgreSQL URL. The convenience `RENSHI_DB_URL` variable is pinned to
the first profile. Use a dedicated database per profile. Immich migrates it on
first start. The tested database used PostgreSQL 17 with pgvector 0.8.6,
pg_trgm, cube, earthdistance, unaccent and uuid-ossp. PostgreSQL provisioning
and backups remain external. The bundle disables automatic Immich database
dumps because its upstream paths target Linux PostgreSQL binaries.

The FUTO Backups migration provider also imports Windows paths as file URLs.
The media API was tested across restarts with this patch. FUTO backup and
restore operations have not been verified. Back up PostgreSQL and the
associated profile files separately.

## Paired development preview

The optional `scripts/renshi-windows/start-preview.ps1` launcher expects a
provisioned isolated agent in `target/renshi-preview` and an existing identity
under `%LOCALAPPDATA%/tsunagi/renshi-preview`. Supply `-ProfileId` and
`-PhoneId` as public hex IDs and `-DatabaseHelper` as the path to a trusted
local PowerShell script. The script must define `Start-RenshiPreviewDatabase`
which accepts a ProcessStartInfo, places the private database URI in its
`RENSHI_DB_URL` environment entry and returns the owned forwarding process.
The launcher scopes this value to the verified profile and closes that
forward when the tray exits. Keep the helper and credentials local.

`--open-immich` requests a one-time browser login after the first profile is
ready. A manual command or profile change cancels a pending launch. Closing
the window leaves the tray active. Use **Open Immich** to reopen Photos.
After a server restart use the new browser tab since HTTP ports can change.

The tray passes a fresh login key, profile, data directory, database URL and
loopback port to `node.exe launch.cjs`. Its startup barrier releases on
`start` followed by a newline after the tray attaches the Windows job. Closing
stdin requests shutdown. Redis receives its random password via stdin.
The API and both dependencies listen on IPv4 loopback. Setup and administrator
registration are disabled. The tray uses the authenticated profile login path.

Keep the database and matching profile folder together. The folder contains
the media library and Immich mount markers, queue, temporary files and model
cache. Existing model files are reused. The upstream download runs on first
use of an uncached model. During a download the tray reads
`models-progress.json`, with the model name, percentage and estimated bytes
per second. The package excludes ONNX weights.

## Local checks

```powershell
$bundle = 'C:\build\renshi\bundle'
& "$bundle\node.exe" --test scripts/renshi-windows/launch.test.cjs
& "$bundle\node.exe" scripts/renshi-windows/verify.cjs $bundle
& "$bundle\node.exe" scripts/renshi-windows/probe.cjs $bundle
& "$bundle\python\python.exe" -B scripts/renshi-windows/progress_test.py
```

The probe starts Redis and the ML service in a temporary directory, tests
authenticated Redis access and the ML ping, then stops both. Use an isolated
test database for a full tray startup check.
