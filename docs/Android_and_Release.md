# Android engineering and release

## Reach on a stock phone

The default target is the US Galaxy S26 Ultra SM-S948U, Snapdragon 8 Elite Gen 5 for Galaxy / SM8850, Adreno 840, arm64-v8a, 12 GB class, Android 17 / API 37 and One UI 9.0. The planned release supports API 28 onward. The seed scanner is CPU-based Java and Kotlin. It needs no root, bootloader changes, device drivers or Shizuku. A locked stock device is the primary acceptance configuration.

| User action | Supported boundary and implementation |
|---|---|
| Scan a download or APK | Existing path uses the Storage Access Framework document picker and a transient read grant. Open a content URI through the resolver, stream its bytes off the main thread, then close it. The file-provider app can independently retrieve a cloud-backed document. |
| Scan a chosen folder | Planned tree grant. Request persistable read access only when a user enables saved folders. Handle grant revocation, provider cycles, file changes and per-tree restrictions. Display selected root, completed count and skipped reasons. |
| Inspect installed apps | Planned PackageManager inventory for the current profile and visible packages. Read accessible base/split APKs, handle install/update races and include per-member status. Other profiles, including a work profile or Secure Folder, have separate visibility. |
| Investigate a finding | Show evidence, scope, data version and review guidance locally. Offer the system's App Info screen for a user-selected app. Any removal or permission change goes through the user's own decision. |
| Keep data current | The APK bundles generation 1. A build given `-PupdateRepository` and `-PupdateRoot` checks its signed TUF repository once a day, on any network or only on unmetered ones, and whenever the user taps "Update now". Its status section shows the data date, the last verified check, the last attempt and the next check, and warns after 72 hours without a verified check. A build without them shows that it does not update. The merged manifest adds `INTERNET`, `ACCESS_NETWORK_STATE`, `WAKE_LOCK` and `RECEIVE_BOOT_COMPLETED`; see `docs/Security_and_Compliance.md`. |
| Protect user privacy | App-private temporary storage, cleanup on completion/error, no analytics or upload in the base build, no persistent file inventory by default. On a future report screen, preview fields and share only after explicit user action. |

Android's UID sandbox limits access to another app's private data, memory and system internals. The regular scan scope is selected files and app artifacts exposed by the platform. On Android 11+, broad visibility is restricted for apps targeting API 30+. Google Play lists antivirus as a potentially eligible core use for `QUERY_ALL_PACKAGES`, subject to its rules and declaration/review process. Start the base channel with the picker and scoped queries. Keep any broad inventory permission in a separate reviewed distribution manifest. Access to all shared files is a separate policy question. The proposed base design needs neither all-files access nor accessibility, VPN or device-admin services. [Android sandbox](https://source.android.com/docs/security/app-sandbox) · [Storage Access Framework](https://developer.android.com/training/data-storage/shared/documents-files) · [Package visibility](https://developer.android.com/training/package-visibility) · [Google Play visibility policy](https://support.google.com/googleplay/android-developer/answer/10158779) · [All-files policy](https://support.google.com/googleplay/android-developer/answer/10467955)

## Parse and manage resources defensively

Begin with one read at a time and a 64 KiB streaming buffer. The starter accepts a 256 MiB whole-file maximum and has a 120-second UI timeout. For APK identity, stage a bounded private copy when a seekable file is necessary. Hash and parse the same staged bytes, check free space first, clean on success or failure and purge abandoned staging at the next start. Never trust provider display names, claimed sizes or MIME types as proof of format. Re-check eligibility and distinguish access errors from malformed input.

For initial archive support propose a 2,000-member cap, one nested archive level, 32 MiB of expanded data per member, 128 MiB cumulative output and a 100:1 expansion ratio once at least 1 MiB has expanded. Measure actual bytes while streaming. Give each parse a 30-second CPU/wall budget with an overall user operation timeout, honor cancellation and close descriptors. Run risky complex parsing in a constrained worker with a narrow file-descriptor interface. Prefer streaming member inspection. Treat duplicate paths, ambiguous names, unsupported compression, encrypted members, symlinks and missing APK splits as concrete coverage events. Keep all parsing static and app-private. Downloaded rule data may select only bounded operations already shipped in the application.

For installed apps, record base APK and available split paths, signing evidence, package version and update timestamp before and after scanning. Invalidate caches on any change. Validate split membership, package/version consistency and signer-set parity before aggregating evidence. Avoid scanning a base APK twice and presenting both copies as independent evidence. [App bundle format](https://developer.android.com/guide/app-bundle/app-bundle-format) · [Installed split paths](https://developer.android.com/reference/android/content/pm/ApplicationInfo#splitSourceDirs)

## Reproduce Android builds

Use JDK 17, Android SDK Platform 37, NDK 28.2.13676358, and Rust 1.85 or later with the `aarch64-linux-android` and `x86_64-linux-android` targets. Rust builds `native/tuf-bridge`: for the host, for `:update:test` and the app's JVM tests, and for both ABIs, which the APK packages (`:app:tufBridgeAndroid`). `-PtufBridge=off` builds an APK without the bridge, and that APK has no update path. `-PupdateRepository=<https URL ending in />` with `-PupdateRoot=<root.json>` gives a build its update path. The build refuses only one of them, a URL that is not https, a file that is not a TUF root, or either with `-PtufBridge=off`. The production host and root keys are the maintainer's. AGP 9.3.0 has a Gradle 9.5.0 baseline and default Build Tools 36.0.0. The wrapper JAR and binary distribution checksum are pinned. Linux/macOS use `./gradlew`, or `bash gradlew` if a ZIP extractor drops execute permission. On Windows use `gradlew.bat`. Run from the project root. [Android 17 SDK](https://developer.android.com/about/versions/17/setup-sdk) · [AGP toolchain matrix](https://developer.android.com/build/releases/agp-9-3-0-release-notes) · [Gradle checksums](https://gradle.org/release-checksums/)

```sh
python3 tools/verify.py
sdkmanager "platforms;android-37.0" "build-tools;36.0.0" "ndk;28.2.13676358"
rustup target add aarch64-linux-android x86_64-linux-android
./gradlew :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug
```

The expected APK path is `app/build/outputs/apk/debug/app-debug.apk`. The instrumented-test APK is `app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk`. With a device or emulator attached, `./gradlew :app:connectedDebugAndroidTest` installs both and runs `DocumentScanTest`. `.github/workflows/android.yml` contains the equivalent CI build and artifact step. CI builds the instrumented tests but doesn't run them, because it has no device. An executed green build, APK hash and device launch are the verification required for issue 01.

CI also runs the upstream [TUF conformance suite](https://github.com/theupdateframework/tuf-conformance) against the update bridge. `./gradlew :update:conformanceClient` writes the suite's entry point, `update/build/conformance/tuf-bridge-client`, with its expected-failures list beside it. `docs/Update_Client_Decision.md` gives the local command and explains each expected failure. Record APK hashes from clean builds (`--rerun-tasks` or a fresh checkout). An incremental build after switching JDKs can package dex files from the earlier JDK (checkpoint 3 in `docs/Status.md`).

## Test the stock S26

With owner-authorized ADB already connected, start with read-only inventory and record only the minimum device fields. The starter does not require ADB on an end user's phone.

```sh
adb shell getprop ro.product.model
adb shell getprop ro.build.version.sdk
adb shell getprop ro.product.cpu.abi
adb shell getprop ro.boot.verifiedbootstate
adb shell getconf PAGE_SIZE
```

| Scenario | Expected observations |
|---|---|
| Clean install, light/dark theme, 200% text, TalkBack, rotate, split-screen | Picker and results reachable, status readable aloud, controls visible, no clipped system bars. Interrupted work restores a truthful state. |
| Two supplied fixtures picked from local storage | Marker → self-test. Ordinary text → no known match. Neither produces a high-confidence alert. |
| No network, slow provider, canceled selection, read grant revoked or folder removed | Offline seed still scans local files. Errors/cancellations preserve scope and never become a clean verdict. |
| Long local file, oversized/empty files, provider returns a pipe | EOF and inclusive byte boundaries are correct. UI remains responsive. Cancellation discards late results. |
| Benign signed base/split, rotated and multi-signer fixtures | Annotations identify exactly which piece and signer rule matched. Missing pieces reduce coverage. |
| Move between app and system settings, restricted background, reboot and battery saver | User choices and durable update state survive. Present last check time and deferred-work status truthfully. |
| Tamper a test feed, revoke a rule, concurrent refresh, interrupt staging or exhaust disk | Rejected targets never activate. A higher corrective generation clears withdrawn evidence. |
| Optional native verifier | Cross-build arm64-v8a and emulator ABI, inspect native dependencies and exercise 4 KiB and 16 KiB page-size environments when using JNI. Use the selected device's measured page size. [Android page sizes](https://developer.android.com/guide/practices/page-sizes) |

Use CI emulators at API 28, 30, 33 and 37, then the physical S26 for storage, thermal behavior, idle scheduling and background restrictions. Future instrumentation starts with `./gradlew :app:connectedDebugAndroidTest` on a selected target. Keep current Google Play Protect settings intact. If using DroidBridge on the owner's phone in a future session, identify the originating ChatGPT conversation first and restore it at the end when feasible. Preserve drafts. Confirm before clearing data, uninstalling, modifying the device or changing security settings.

**Performance experiment.** Record thermal/battery state, source type, file size, app/DB revision and trial count. Use repeatable benign local data at 1, 32 and 256 MiB, five warm and five cold runs per size. Measure wall time, P50/P95 throughput, peak extra PSS and cancellation latency. Proposed budgets on the S26 are at least 20 MiB/s P50 for the 256 MiB local case, under 64 MiB incremental PSS, and under one second to acknowledge cancellation. Report slow provider I/O separately. Profile worker backoff and battery impact using measured runs before publishing any power claims.

## Maintainer release and recovery

Before a release, review `docs/Security_and_Compliance.md`: the OWASP MASVS self-check, permissions, data flows, licenses and the open items, which include the third-party notices. Formal certification such as App Defense Alliance MASA needs an authorized lab and is the maintainer's decision. Keep data-license notices, source revision and build inputs with every release. Protect the Android signing identity separately from TUF keys. Lock and verify dependencies, pin action commits, generate an SBOM, run dependency scanning and privately triage security reports. Compare two isolated unsigned builds with the same pinned inputs. Document any byte differences and verify the signed output using `apksigner verify --verbose --print-certs`. Publish a changelog, privacy policy, supported scope, measured accuracy, corrections endpoint and incident contact only after the maintainer supplies actual destinations. [Android app signing](https://developer.android.com/studio/publish/app-signing) · [apksigner](https://developer.android.com/tools/apksigner)

A test rollback consists of cancelling a scan or refresh, revoking a chosen folder grant, deleting only test staging, or publishing a higher signed generation that retracts a bad rule. Keep release downgrade protection intact. Isolate debug/test keys and database generations from production. A dangerous production signing incident needs a separately authenticated recovery and documented verification by a second maintainer.
