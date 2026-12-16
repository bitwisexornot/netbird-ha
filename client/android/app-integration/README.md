<!-- README.md | client/android/app-integration/README.md | rev 4.1.0 -->
# Android client integration

The Android app is a separate upstream project. This directory contains a source patch for [netbirdio/android-client at 2370dfa80de8906dd445ea81c40c8d89931b8cea](https://github.com/netbirdio/android-client/tree/2370dfa80de8906dd445ea81c40c8d89931b8cea) and its upstream GPLv3 license. The patch does not include an app binary or third party vendor implementation. Keep this distribution separate from the Go library.

1. Clone the Android project and check out exactly that revision. Set `fork` to the absolute checkout path of this fork in the example below. Use a clean Android worktree.
2. Apply the patch. Populate the Android project's `netbranch` directory with this revision of NetBranch. Do not initialize that submodule from upstream over this checkout.
3. Use Android SDK platform 36 (minimum API 26), NDK 23.1.7779620, JDK 17 and the donor Gradle 8.14.3 wrapper in an isolated build environment. Use Go 1.26.10 and build both `gomobile` and `gobind` from `golang.org/x/mobile` at `v0.0.0-20260816165457-f98cc9b3c733`. Rebuild the complete AAR from this source using the donor's `build-android-lib.sh`, then use its Gradle wrapper to assemble a debug app. Do not link a previously published AAR.
4. Provision the private application directory returned by `getNoBackupFilesDir()` with the two approved files described in [native enrollment](../../PORTAL.md). Put both files directly in this directory, mode 0600 with a 0700 parent. Use the absolute app-private path for `caFile`. Use managed provisioning on the device. Interactive login checks the active Activity before any Management probe and again before transferring proof. The service derives the app's adjacent `no_backup` directory from the absolute `Context.getCacheDir()` returned by the pinned companion. The Activity must supply the same root. A TV or background process cannot initiate a fresh approval. An always-on reconnect rechecks the enrollment and pending receipt before requesting a new map. No URL, key or path is accepted through a browser callback.
5. Use the peer-bound CLI contract documented in [the native enrollment guide](../../PORTAL.md). Rebuild the mobile binding from this version. Do not distribute a client in a mixed fleet requiring the direct endpoint policy until a supported enforcement implementation passes independent packet cutoff tests. Android still refuses the kernel-only policy.
6. Do not release the app until the device qualification below passes. If profile decryption fails, stop and use the recovery procedure. Never generate another local identity to work around a lost wrapping key.

```sh
git clone https://github.com/netbirdio/android-client.git android-client
cd android-client
git checkout --detach 2370dfa80de8906dd445ea81c40c8d89931b8cea
git apply --check "$fork/client/android/app-integration/native-portal.patch"
git apply "$fork/client/android/app-integration/native-portal.patch"
git clone --no-local "$fork" netbranch
./build-android-lib.sh 4.1.0
./gradlew :app:assembleDebug
```

## Binding contract

The Go module pins the mobile tooling. `abi.sha256` records selected generated Java sources. Their signatures were generated with `gobind` for Android arm64. These hashes concern generated interfaces only. They do not establish an AAR build, APK build or device test.

```sh
cd "$fork"
go build -o /tmp/netbranch-gobind golang.org/x/mobile/cmd/gobind
GOOS=android GOARCH=arm64 CGO_ENABLED=0 /tmp/netbranch-gobind -lang=java \
  -javapkg=io.netbranch.gomobile -outdir=/tmp/netbranch-bindings ./client/android
(cd /tmp/netbranch-bindings/java && sha256sum -c "$fork/client/android/app-integration/abi.sha256")
```

The Activity supplies a short-lived input interface through the in-process service binding. A protected native dialog uses the secure window flag, disables saved state, autofill, selection, context-menu paste and drag insertion, hides credentials and rejects obscured touches. Username, password and current unused 6–10 digit factor must arrive in that order. Activity prompts expire after 110 seconds of elapsed time. Activity pause and profile changes invalidate the attempt. The service can reconnect an admitted peer without foreground input. It cannot start a sign-in from a background tile. A distinct app process or remote Binder implementation would require a separate security review.

The Application registers an Android Keystore bridge before reading profiles. A non-exportable AES key wraps the local WireGuard, peer signing, SSH and pre-shared keys together with AES-GCM and a fresh IV. The app checks the Keystore wrapping key's hardware security status before use. It records `hardware` or `software` with a trailing newline in the private `key-custody` file. Software wrapping requires explicit site approval through an ordinary no-backup `allow-software-wrap` file containing exactly `approved` followed by LF. Omit that file on sites requiring hardware wrapping. The peer key still enters the running VPN process. Hardware custody of the WireGuard key is not implied. The manifest and rules exclude backups and device transfers.

## Source verification

The SHA-256 of `native-portal.patch` is `a678f03871a384f57a929ff5c90bc18da32b8af11cabde41be4833bbb2604838`. In the Debian Trixie QEMU guest, Git checked the patch against the pinned donor, applied it and verified that it could be reversed. All nine file hashes matched the patch's expected output. All five regenerated Java API hashes matched `abi.sha256`. No SDK, NDK, AAR, APK or physical-device result is asserted. The framework receives the system VPN revoke channel. The app's own binder accepts only direct same-process calls. Withdrawal-sensitive deployments remain unavailable on Android until a separately qualified OS enforcement mechanism is provided.

## Required qualification

Exercise initial provisioning and consent, foreground login, an expired factor and a fresh second submission, process death during each write, Activity rotation, lock and unlock, switching profiles while waiting, interrupted logout, Wi-Fi to mobile transition, long suspend, stale or withdrawn signing keys, system backup and restore, missing or invalid Keystore data, denied VPN permission and TV refusal. Verify no secrets in logs, history, screenshots, notifications, restored UI state or unencrypted profile files. Record exact operating systems, SDK, NDK, app build, binding hashes and test results before distribution.
