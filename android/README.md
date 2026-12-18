# Android client

Tsunagi owns the device identity, profile, pairing, foreground mesh agent and plugin settings. The Android UI uses one active profile. It does not expose a profile switcher. Removing the host deletes its local identity. Removing an add-on preserves the host's data and the saved plugin choice.

Install the optional APKs with the same signing certificate and package family as the host. A missing, disabled, incorrectly signed or incompatible add-on appears dimmed. Hold its name for the requirement. **Plugins** enables or disables installed features. The base app can run without either APK.

- **VPN** supplies the Android consent activity and VPN interface service. Its private Binder connection passes the local interface plan and file descriptor. The host retains the existing shared VPN controls, routing, transport and keys.
- **Airs** opens the separate conversation and endpoint screen. A signature-protected provider exposes the active profile's Airs commands. The host retains the endpoint registry, local gateway and network service. See [AI endpoints](../docs/ai-endpoints.md).
- **Renshi** is a photo client. It requires the signed companion and a reachable library. No VPN APK, VPN consent or overlay network is required. The host checks for existing VPN consent silently on startup. Only an explicit VPN action can request it. A companion may open **My devices** with an invitation for review. Joining still requires confirmation. Pairing alone grants no Immich session.

## Pair devices

The devices icon on the home screen opens **My devices**. Choose **Invite**
and tap the QR icon to invite another device, or choose **Enter code** and tap the scanner icon to
read an invitation using the camera. Pasting works without camera access.
Tap **Review**, then **Join group** to share profile keys and network credentials.

## Build from source

Open this directory in Android Studio. The debug prototype targets ARM64 devices running Android 8 or later with OpenGL ES 3. Install SDK Platform 35 and the NDK with the SDK Manager. Point `ANDROID_HOME` at your SDK and `ANDROID_NDK_HOME` at the installed NDK directory. The Gradle launcher needs a JDK, such as the one bundled with Android Studio.

From the repository root, with Cargo and cargo-ndk on your PATH:

```sh
rustup target add aarch64-linux-android
cargo install cargo-ndk --version 4.1.2 --locked
cd android
./gradlew :app:assembleDebug :vpn:assembleDebug :airs:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r vpn/build/outputs/apk/debug/vpn-debug.apk
adb install -r airs/build/outputs/apk/debug/airs-debug.apk
```

To keep an installed release intact, add `-PtsunagiPreview=true` to the build. Install from each module's `build/preview/outputs/apk/debug` directory. **Tsunagi Preview** uses the separate package family `cy.hexor.tsunagi.preview` and creates its own identity. Tap **Allow VPN** explicitly in Preview. Android may disconnect another active VPN when you grant consent.

Open **Tsunagi** to start the agent. Android asks for permission when the VPN APK is present. If declined, the agent can still serve Airs. Tap **Allow VPN** to retry. The foreground service continues after the activity closes. **About → Stop agent** keeps it stopped across launches. The app-private state directory holds the device identity and its saved networks.

The Rust agent owns one interface across the active networks. The Android service establishes the TUN and supplies its descriptor when addresses or exit routes change. Discovery and transport sockets use the selected physical network. TCP health checks bind to the VPN and the address of their own mesh network. The per-network transport selector offers `wg`, `awg`, `wg-quic` and `tcp-tls` in the same default order as the desktop. Each network retains its saved selection and priority. An advertised remote exit can carry the phone’s IPv4 internet traffic.

When Android chooses the first VPN address for a connection to another mesh, tsunagi translates TCP, UDP and ICMP echo traffic to that mesh’s address and returns replies to the original socket. Applications using other IPv4 protocols should bind to the address of their target mesh. If two sockets would use the same addresses, ports and protocol on the wire, the existing flow keeps its binding.

Applications using Android’s system resolver can connect to `<member>.<network>` and `<vip>.<network>`, for example `k8s.tsng:6443`. The VPN answers UDP and TCP DNS questions locally using the same signed roster and service records as the desktop. Unknown names in a joined mesh receive an authoritative negative answer. Other names go to Android’s resolver on the underlying Wi-Fi or cellular network, including while using a remote exit. Android 10 and later support arbitrary external DNS record types. On Android 8 and 9 the system lookup API supplies external A and AAAA records.

The tray and Android use the same egui network tiles, join form, device list, VIP editor and live traffic diagram from `crates/tsunagi-ui`. On Android, the Rust activity view opens each form in the current viewport. Kotlin handles the service, connectivity, rendering surface, input and clipboard.

Rotate the phone to select a network on the left and see its settings on the right. **Devices** opens a table sized to the screen. Tap a peer for its version, data path and traffic. Connected peers with the same verified profile share a subtle background tint. Unverified or offline rows keep their ordinary striping. A green check marks a ready data channel, an amber spinning arc indicates a pending connection, and a red warning opens the error details. Hold an icon for its label. Rotating the phone keeps the selected peer and any edits in the VIP editor.

Tap the round exit button at the bottom right of the home screen. The list groups available gateways by network and shows each peer’s measured data RTT and path. **No exit node** returns to this phone’s internet connection. Tap a row and confirm to route IPv4 internet traffic through it. The selected exit has an ongoing notification, including when the peer is offline. **Disconnect exit node** restores the ordinary internet route and keeps mesh access and DNS active. The host keeps a foreground notification while running. Android controls the system VPN indicator. Android 13 and later request notification permission for the exit notice. Starting with Android 14, an unlocked device allows an individual swipe to dismiss an ongoing VPN notification. [Android notification behavior](https://developer.android.com/about/versions/14/behavior-changes-all#non-dismissable-notifications)

Tap the speedometer beside a network name in the exit list to test its compatible online exits one at a time. Each row shows download and upload in Mbit/s. The stop button ends the test and skips queued peers. Testing keeps the current exit selection.

To switch the exit from the notification shade, edit Android Quick Settings and add **Tsunagi Exit**. The first tap opens the exit chooser if you have never used one. Subsequent taps disconnect the selected exit or reconnect the last peer in its original network. The tile shows the peer name and whether the selected peer is offline. Mesh access stays available when the exit is off.

## Check two networks on an emulator

Use a disposable ARM64 emulator. For a native x86_64 emulator, install the Rust target `x86_64-linux-android`, add `-PtsunagiEmulator=true` and use `app/build/emulator` in place of `app/build`. The test establishes a temporary VPN, sends UDP and system pings through the production TUN adapter to a local echo peer in each subnet, and checks that the originating applications receive their replies. Set `ANDROID_SERIAL` to that emulator's serial and run from the `android` directory.

```sh
./gradlew :app:assembleDebug :app:assembleDebugAndroidTest :vpn:assembleDebug
adb -s "$ANDROID_SERIAL" install -r app/build/outputs/apk/debug/app-debug.apk
adb -s "$ANDROID_SERIAL" install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb -s "$ANDROID_SERIAL" install -r vpn/build/outputs/apk/debug/vpn-debug.apk
adb -s "$ANDROID_SERIAL" shell appops set cy.hexor.tsunagi.vpn ACTIVATE_VPN allow
adb -s "$ANDROID_SERIAL" shell am instrument -w cy.hexor.tsunagi.test/androidx.test.runner.AndroidJUnitRunner
```

## Configure GitHub release signing

The release workflow currently publishes only the host. Companion packaging and publication are separate. Pushing a release tag such as `v2.0.1` builds and signs the ARM64 APK on macOS. Its Android version name is `2.0.1`. The workflow run number supplies the Android version code. A rerun of the same workflow run keeps that code. The publish job attaches the verified APK alongside the desktop packages.

Before the first release, configure two repository Actions secrets. Use a dedicated single-key PKCS12 keystore with the same password for the keystore and key. Keep a private backup of the file and password so future releases can update existing installations. To create the first key, run this command once.

```sh
keytool -genkeypair -storetype PKCS12 -keystore "$HOME/tsunagi-release.p12" \
  -alias tsunagi -keyalg RSA -keysize 3072 -validity 10000
```

From this repository, upload the keystore. Enter its password when the second command prompts for it.

```sh
base64 < "$HOME/tsunagi-release.p12" | gh secret set ANDROID_KEYSTORE_BASE64
gh secret set ANDROID_KEYSTORE_PASSWORD
```

Missing signing credentials or a failed APK check stop publication. After correcting the secrets, rerun the failed release jobs for the same tag.
