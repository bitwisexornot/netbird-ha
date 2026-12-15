<!-- README.md | client/android/app-integration/README.md | rev 1.0.0 -->
# Android client integration

The Android app is a separate upstream project. This directory contains a source patch for [netbirdio/android-client at 2370dfa80de8906dd445ea81c40c8d89931b8cea](https://github.com/netbirdio/android-client/tree/2370dfa80de8906dd445ea81c40c8d89931b8cea) and its upstream GPLv3 license. The patch does not include an app binary or third party vendor implementation. Keep this distribution separate from the Go library.

1. Clone the Android project and check out exactly that revision. Set `fork` to the absolute checkout path of this fork in the example below. Use a clean Android worktree.
2. Apply the patch. Populate the Android project's `netbird` directory with this revision of the HA fork. Do not initialize that submodule from upstream over this checkout.
3. Install the Android SDK and the NDK pinned by the Android build script in an isolated Android build environment. Rebuild the complete AAR from this source using the donor's `build-android-lib.sh`, then use its Gradle wrapper to assemble a debug app. Do not link a previously published AAR.
4. Provision the private application directory returned by `getNoBackupFilesDir()` with the two approved files described in [native enrollment](../../PORTAL.md). Put both files directly in this directory, mode 0600 with a 0700 parent. Use the absolute app-private path for `caFile`. Use managed provisioning on the device. No URL, key or path is accepted through a browser callback.
5. Do not release the app until the device qualification below passes. If profile decryption fails, stop and use the recovery procedure. Never generate another local identity to work around a lost wrapping key.

```sh
git clone https://github.com/netbirdio/android-client.git android-client
cd android-client
git checkout --detach 2370dfa80de8906dd445ea81c40c8d89931b8cea
git apply --check "$fork/client/android/app-integration/native-portal.patch"
git apply "$fork/client/android/app-integration/native-portal.patch"
git clone --no-local "$fork" netbird
./build-android-lib.sh
./gradlew :app:assembleDebug
```

## Binding contract

The Go module pins the mobile tooling. `abi.sha256` records selected generated Java sources. Their signatures were generated with `gobind` for Android arm64. These hashes concern generated interfaces only. They do not establish an AAR build, APK build or device test.

```sh
cd "$fork"
go build -o /tmp/netbird-gobind golang.org/x/mobile/cmd/gobind
GOOS=android GOARCH=arm64 CGO_ENABLED=0 /tmp/netbird-gobind -lang=java \
  -javapkg=io.netbird.gomobile -outdir=/tmp/netbird-bindings ./client/android
(cd /tmp/netbird-bindings/java && sha256sum -c "$fork/client/android/app-integration/abi.sha256")
```

The Activity supplies a short-lived input interface through the in-process service binding. A protected native dialog prevents screenshots, disables saved state and autofill, hides the credential fields and rejects obscured touches. Activity pause and profile changes invalidate the attempt. The service can reconnect an admitted peer without foreground input. It cannot start a sign-in from a background tile. A distinct app process or remote Binder implementation would require a separate security review.

The Application registers an Android Keystore bridge before reading profiles. A non-exportable AES key wraps the local WireGuard, peer signing, SSH and pre-shared keys together with AES-GCM and a fresh IV. The peer key still enters the running VPN process. Hardware custody of the WireGuard key is not implied. The manifest and rules exclude backups and device transfers.

## Required qualification

Exercise initial provisioning and consent, foreground login, an expired factor and a fresh second submission, process death during each write, Activity rotation, lock and unlock, switching profiles while waiting, interrupted logout, Wi-Fi to mobile transition, long suspend, stale or withdrawn signing keys, system backup and restore, missing or invalid Keystore data, denied VPN permission and TV refusal. Verify no secrets in logs, history, screenshots, notifications, restored UI state or unencrypted profile files. Record exact operating systems, SDK, NDK, app build, binding hashes and test results before distribution.
