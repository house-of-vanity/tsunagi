# Renshi 連詩 for Android

Renshi builds the Immich Flutter client as an independently installable Tsunagi plugin.
`prepare.mjs` exports the mobile app, native codecs, OpenAPI templates, translations and license from Immich `v4.0.0-rc.0` at `a703878dd77033f004c065951ab13622e35190bf`. The source repository is read only. The build directory contains private staging copies and generated code. No Flutter toolchain is required to build the other Tsunagi APKs.

## Build from Windows

Use PowerShell 7, Git for Windows with Bash and patch, Node 20+, JDK 21, Flutter 3.47.9, the Android SDK, Rust with rustup, NASM 2.16.03 and LLVM with libclang. Set `JAVA_HOME` and `ANDROID_HOME`. A copy of Flutter in `android/renshi/build/flutter` and NASM in `android/renshi/build/nasm-2.16.03` also work. The native Flutter hook uses the Rust version in the upstream crate. Gradle installs the Android SDK components it needs when licenses are already accepted.

Run these from the Tsunagi root with a local Immich checkout containing the pinned tag.

```powershell
$env:IMMICH_SOURCE = 'C:\Users\ab\repos\immich'
node --test android/renshi/prepare.test.mjs
./android/renshi/build.ps1 -Source $env:IMMICH_SOURCE -LlvmPath 'C:\Program Files\LLVM'
./android/renshi/build.ps1 -Source $env:IMMICH_SOURCE -LlvmPath 'C:\Program Files\LLVM' -Preview
```

The standard output is `build/renshi-debug.apk` with package `cy.hexor.tsunagi.renshi`.
The parallel preview is `build/renshi-preview.apk` with package `cy.hexor.tsunagi.preview.renshi`.
All APKs in a set must use the same Android signing identity. Avoid overlapping builds of the two Renshi variants in the same directory.

## Pairing and session boundary

The login form accepts an optional one-time code. The client checks the Tsunagi package signature, opens its pairing activity with `startActivityForResult` and leaves code confirmation to Tsunagi. Both variants use action `cy.hexor.tsunagi.PAIR_RENSHI` and the optional extra `code`. An empty field opens pairing for QR input.

The client waits for a verified provider at `content://<host-package>.renshi.bridge`. The call `session.v1` returns a bundle with `apiUrl` and `accessToken` for the active Tsunagi profile. The endpoint must match `http://127.0.0.1:<port>/api`. A working session requires a host-side gateway and a valid authenticated Immich session. The gateway must stay available for background uploads and enforce profile and device authorization. The current client does not implement that host service or issue credentials. Absent or incompatible providers leave the pairing page visible.

On restart Renshi restores the saved token in Immich's Android cookie jar before opening the timeline. Immich still validates it with the server. An existing session keeps its sync cursor. The profile subtitle reports the live WebSocket state. The underlying profile ID and account email stay unchanged.

If remote sync fails, **Retry** on the backup screen requests a fresh sync. Uploads start only after a successful sync and while backup remains enabled. This lets users retry a connection without toggling their backup preference.

The mobile and tablet settings menus filter managed sections by stable enum name, so new upstream sections remain visible by default. Backup retains the Immich Drift candidate query, MediaStore observer and WorkManager jobs. Background uploads now reuse the bounded three-worker pool and request a retry after a cancelled batch. A media change seen while the app is open is deferred and the worker runs when the app leaves the foreground. The Backup screen is one Renshi page (`presentation/renshi/backup.dart`): status, server storage, current uploads, problems and folders. It reads local state on entry and syncs with the server only on pull-to-refresh or when backup is switched on. Recovery works at file boundaries. No new byte-range resume protocol is introduced.

To change the Immich version, update the tag and commit in `prepare.mjs`, verify the generator checksum, and rerun the tests. Each transformation requires a single matching anchor. Review changes to login, background workers and settings before shipping a new revision. Follow the upstream AGPL terms when distributing the derived APK and its corresponding source.
