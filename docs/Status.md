# Status

## Resume point

- Branch `work/execution`, saved to `Zfkirke0109/Galaxy-Guard` (public) with a draft pull request into `main`. `main` holds the unmodified handoff snapshot (commit 3e7bed9).
- Plan: `docs/Execution_Plan.md` (issues 01–14 in dependency order). Baseline: `docs/Implementation_Plan.md`.
- Next step: finish issue 02. Run both harmless fixtures through the system picker on the API 37 emulator, then add the instrumented `DocumentScanTest` with a debug-only provider (throttled read, cancel, rotation, revoked grant, `SecurityException` on open, oversize) and `tools/scan.py` parity fields (`verdict`, `coverage`, `reason`).
- After that: issue 04, then 03, then 05–14, as ordered in the execution plan.

| Component | Status |
|---|---|
| Source, licensed seed, host tools and tests | Included. Host verification passes (see the checkpoint log). |
| Android APK build | The debug APK builds and lint passes (issue 01). The signed release is issue 14. |
| Stock-device validation | Not started on the physical S26. The API 37 emulator test is in progress (issue 01). The physical device is blocked; see Blockers. |
| Single-file scan contract | Engine, state machine and app wiring are done. Device and instrumented tests are open (issue 02). |
| Signed production repository and client updater | Pending issues 03–07. |
| Threat accuracy and public release | Pending independent evidence, issues 12–14. |

## Checkpoint log

### 2026-12-04 · Issues 01 and 02, checkpoint 1

**Environment.** Linux x86_64 container with no KVM:
- JDK 21.0.13.1 is the container default and was used for the issue 02 builds. JDK 17 is installed; CI uses JDK 17.
- Gradle 9.5.0 wrapper (checksums pinned by `test_wrapper_matches_published_checksums`) and AGP 9.3.0.
- SDK `platforms;android-37.0` and `build-tools;36.0.0`.
- Emulator: the `aosp_atd` API 37 x86_64 image under software emulation (TCG). This is **not** the physical Galaxy S26 Ultra; every device result below is marked [emulator].

**Issue 01: baseline build**

| Check | Command | Result |
|---|---|---|
| Host verification at handoff | `python3 tools/verify.py` | Passed: 23 Python tests, 12 Java engine checks. |
| Gradle gate at handoff | `./gradlew :engine:check :app:assembleDebug :app:lintDebug` | **Failed.** Gradle 9 fails `:engine:test` because it found no JUnit tests (`failOnNoDiscoveredTests`). |
| Fix, commit a299c83 | as above | Passed. Engine suites run through `EngineSelfTest`; the empty JUnit task is disabled explicitly; `test_engine_suites_registered` fails if a suite is not registered. |
| CI SDK install | `sdkmanager "platforms;android-37"` | Installs nothing and still exits 0, because the published package ID is `platforms;android-37.0`. Fixed in c0adf9a and guarded by `test_ci_installs_the_compile_sdk_platform`. |
| Debug APK at c0adf9a | `:app:assembleDebug` | JDK 17 build: SHA-256 `3ccbd357487be7637ccbd0a675b6e10f713711f95f65d36350acd7415a1061c2`. JDK 21 build: `8fc54d1542d9e5f7e347da420e3fc54971748f785bb323178424496680c72bc8`. They differ only in `classes2.dex` (the engine's javac output), so a pinned toolchain is required for reproducible builds (issue 14). |
| Lint, AGP 9.3.0 on JDK 17 | `:app:lintDebug`, with and without `checkDependencies` | Passed. The JDK 17 lint crash listed in the AGP release notes did not reproduce, so there is no AGP bump in issue 01; this is revisited in issue 14. |
| Emulator, `google_apis` API 37 image | boot and install | Unusable under TCG: the system_server watchdog restarts the system, so package-manager calls flap. Switched to the `aosp_atd` image with multi-threaded TCG and `ro.hw_timeout_multiplier=8`. |
| [emulator] Fixture test | install, cold launch, pick `fixtures/self-test.txt` and `fixtures/ordinary.txt` | **Pending.** The emulator was still booting at this checkpoint. |
| GitHub Actions | `android.yml` | First runs happen when this branch is pushed. On `main` (the handoff snapshot) the run is expected to fail with the Gradle 9 error above; the PR branch carries the fix. |

**Issue 02: single-file scan contract (in progress)**

| Commit | Change | Tests |
|---|---|---|
| e8b0821 | The engine has a typed `ScanReport` (schema 1): verdict, coverage and reason enums; database identity; evidence. `DocumentScan` maps each read failure to its own reason, and a report without complete coverage never carries a digest or reaches the lookup. | `ScanReportTest`. Engine checks went from 12 to 69 across 9 tests. |
| de60f3b | `ScanController`: one read at a time, job tokens, a 120 s timeout. A cancelled, timed-out or superseded job cannot publish. Saved state holds only screen state; process death during a read restores `INTERRUPTED`. | `ScanControllerTest`: 10 JVM tests, 0 failures. |
| c2ce67f | The app runs SAF reads through the controller and engine. Cancelling also cancels the provider call and closes the stream. `ReportText` gives each reason its own message. Cloud backup, device transfer and legacy backup exclude every app data domain. | `test_backup_and_device_transfer_exclude_app_data` failed first, then passed. |

Gate at c2ce67f:
- `python3 tools/verify.py` passed: 26 Python tests, 69 Java engine checks in 9 tests.
- `:engine:check :app:testDebugUnitTest :app:assembleDebug :app:lintDebug` passed.
- Lint: 0 errors, 5 warnings. `AndroidGradlePluginVersion` and `GradleDependency` ×3 are deferred to issue 14. `MissingApplicationIcon` is deferred to release.
- Debug APK `app/build/outputs/apk/debug/app-debug.apk` (JDK 21): SHA-256 `aefbd7968e2d41ca7cdad4e1d470870df413e19e91b861fde662195c2acff939`.

**Decisions**
- Engine tests stay dependency-free `main()` suites, so `tools/verify.py` can still compile them with javac alone.
- Device tests in this container use the API 37 `aosp_atd` image. Issue 13 still requires the physical S26.
- The base channel's merged manifest contains only androidx.core's signature-level `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`. The plan's permission table now says so.
- Publication: on 2026-12-04 the maintainer created the public repository `Zfkirke0109/Galaxy-Guard` for this work. Pushing `main` turns on the existing `daily-candidate.yml` schedule (04:23 UTC). That job is read-only and keeps its artifact for 14 days. It can be paused under Actions → Daily indicator candidate → Disable workflow.
- App name: "Galaxy Guard" is a maintainer decision. "Galaxy" is a Samsung trademark, so check it before using it as a store listing name. The `applicationId` and label are unchanged.

**Blockers**
- Physical Galaxy S26 Ultra (Android 17): the DroidBridge connector returns HTTP 503 and no Remote Control computer is attached. Physical-device results remain open for issues 01, 02 and 13.
- `api.github.com` is blocked in this container, so `publisher/build_feed.py --latest` cannot run here. GitHub Actions can run it, and the pinned CSV can be replayed locally.
- Maven Central intermittently answers HTTP 429. Builds here use a retry wrapper with `--max-workers=1`.
