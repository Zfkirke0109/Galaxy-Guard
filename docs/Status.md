# Status

## Resume point

- Branch `work/execution` is pushed to `Zfkirke0109/Galaxy-Guard` (public). `main` holds the unmodified handoff snapshot (commit 3e7bed9). The draft pull request into `main` could not be opened from this session: GitHub answered 403 "Resource not accessible by integration". Open it from the branch page, or reconnect GitHub for Claude and install the Claude GitHub App on the repository.
- Plan: `docs/Execution_Plan.md` (issues 01–14 in dependency order). Baseline: `docs/Implementation_Plan.md`.
- Done since checkpoint 2: CI runs the app's JVM tests and builds the instrumented tests (ef64e30). Issue 03, the update trust root, is done on the host: 979a9de, 7e2209f, f0f71ce and 744cfb1, plus the decision record `docs/Update_Client_Decision.md`. See checkpoint 3.
- Done since checkpoint 3: issue 05, the production evidence store, on the host: 4093c19 and 0726aaf. See checkpoint 4.
- Done since checkpoint 4: issue 06, the signed feed round trip, on the host: a622b04, 6a3fb7d, 0d66c4e, 3324aab and 9539368. See checkpoint 5.
- Next step: issue 07, daily checks and manual refresh (`docs/Execution_Plan.md`). Start with a failing `UpdateWorkerConcurrencyTest` (work-testing): a periodic run and "Update now", started together, go through one coordinator and activate at most once. Then `UpdateScheduler` (unique 24 h periodic work, a network constraint, an optional unmetered preference, capped exponential backoff), `UpdateWorker`, and the status screen. The screen shows the last attempt, the last verified check, the active generation, its data date and the next eligible window, warns after 72 h without verification, and explains `Deferred(CLOCK)`. The app has no production root or repository URL, so tests run the worker against the fixture feed, and shipped builds schedule nothing until the maintainer provides them.
- Waiting on a device: the fixture test, `DocumentScanTest` and `TufBridgeOnDeviceTest` (issues 01, 02 and 06). The API 37 emulator cannot boot in this container. On a device with USB debugging and the APKs from checkpoint 5:
  1. Uninstall any debug build made from 4093c19 to 6a3fb7d first, or clear its data: schema v2 changed in place in 0d66c4e, and those builds' databases do not match it.
  2. `adb install -r app/build/outputs/apk/debug/app-debug.apk` and `adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk`.
  3. `adb shell am instrument -w com.zfkirke0109.threatscanner.test/androidx.test.runner.AndroidJUnitRunner`.
  4. Push `fixtures/self-test.txt` and `fixtures/ordinary.txt` to `/sdcard/Download/`, open the app, pick each file and compare the report with `python3 tools/scan.py <file>`.

| Component | Status |
|---|---|
| Source, licensed seed, host tools and tests | Included. Host verification passes (see the checkpoint log). |
| Android APK build | The debug APK builds and lint passes (issue 01). It packages the update bridge for arm64-v8a and x86_64 (issue 06). The signed release is issue 14. |
| Stock-device validation | Not started on the physical S26. The API 37 emulator test is in progress (issue 01). The physical device is blocked; see Blockers. |
| Single-file scan contract | Engine, state machine, app wiring and `tools/scan.py` parity are done. The instrumented tests compile but have not run on a device (issue 02). |
| Reproducible intelligence candidates | Done (issue 04): source registry, poll record, diff, gates and withdrawals. A live replay matched the seed byte for byte. |
| Update trust | tough 0.24.0 behind `native/tuf-bridge` is selected (issue 03, `docs/Update_Client_Decision.md`). It matches python-tuf on all 16 reference steps, and the upstream conformance suite passes 90 of 119 tests; each of the 29 expected failures has a recorded cause. Packaged in the APK for arm64-v8a and x86_64 (issue 06), but it has not run on a device. Online activation stays off: there is no production root or repository URL. |
| Evidence store | Done on the host (issue 05): schema v2 with generations, atomic activation, withdrawals and reader pins, tested on Android's SQLite classes under Robolectric. The app looks digests up in it. |
| Signed feed and client updater | Done on the host (issue 06): the publisher builds and signs generations, and the app's client verifies them over HTTPS and activates them. The nine-step fixture feed passes end to end on the JVM. Nothing in the app starts an update yet (issue 07), so installs still hold only the bundled seed. |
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

### 2026-12-05 · Issues 02 and 04, checkpoint 2

**Issue 02: single-file scan contract (continued)**

| Commit | Change | Tests |
|---|---|---|
| df917bf | `tools/scan.py` prints the engine's ScanReport v1 under a new `report` key and keeps its earlier fields. Values come from the engine's enums. A stopped read has its own reason, and an incomplete scan exits with status 2. | `ReportParityTests` (4 tests) failed first, then passed. `tools/verify.py` passed: 30 Python tests, 69 Java engine checks. |
| a90b65e | `DocumentScanTest` covers 8 cases: both fixtures; cancel releasing a blocked read; rotation keeping the running scan; denied open; missing document; provider failure mid-stream; oversize. It uses a debug-only, unexported `FixtureProvider`. Document reads now call `ParcelFileDescriptor.checkError()` at end of stream, so a provider that fails after writing part of a file gives `READ_ERROR` instead of a complete-looking digest. | `test_fixture_provider_is_debug_only_and_private` failed first, then passed. `tools/verify.py` passed: 31 Python tests, 69 Java engine checks (re-run at this commit). `:engine:check :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug` passed, with lint 0 errors and 5 warnings. |

Artifacts at a90b65e (JDK 21):
- Debug APK `app/build/outputs/apk/debug/app-debug.apk`: SHA-256 `327e8aa9dab07ddfa3453261ca884d7f388679abd690b14b803a6a1ab1ae4cc8`.
- Test APK `app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk`: SHA-256 `fa7b7765f37b290a6181839e2aee85ed03f4e6c2c14d151c550d52d55f59022f`.
- The instrumented tests have **not run**; see the emulator row below.

**Issue 04: reproducible intelligence candidates (done, 4affe13)**

| Step | Result |
|---|---|
| 04.1 registry | `publisher/sources.json`, schema 1. Only `echap` is enabled. MalwareBazaar is listed, disabled and unreviewed. Budgets cannot exceed 16 MiB, 200,000 rows and 60 s. Fetch endpoints stay in code. `test_source_registry_rejects_unapproved_source` failed first, then passed. |
| 04.2 poll record | `poll.json` with `changed`, `unchanged` or `failed`. `test_unchanged_source_records_successful_poll` failed first, then passed. Two earlier publisher tests were updated for the new exit codes and record. |
| 04.3–04.4 diff, gates, withdrawals | `diff.json` against `--promoted` (default `seed/`), the gates `removals_over_5_percent`, `count_change_over_25_percent` and `new_source`, and `publisher/withdrawals.json`. `test_source_rollback_and_withdrawal`, `test_withdrawal_file_is_validated` and `test_replay_is_byte_identical` failed first, then passed. |
| 04.5 live replay | The pinned CSV from `raw.githubusercontent.com` (357,917 bytes, SHA-256 `15012b7c…352f`) was replayed twice into new directories. The two candidates were byte-identical and equal the seed's raw, canonical and SQLite digests. Both polls were `unchanged`, with no gates. |
| 04.6 workflow and time budget | The daily workflow writes `poll.json` through `--poll` and uploads it even when the poll fails. The `seconds` budget now bounds the whole download, not only each socket read. `test_daily_workflow_keeps_every_poll_record` and `test_download_enforces_byte_and_time_budgets` failed first, then passed. |

Gate at 4affe13: `python3 tools/verify.py` passed, with 38 Python tests and 69 Java engine checks in 9 tests. Both workflow files parse with PyYAML and Ruby's YAML. There were no Android changes, so the Gradle gate was not re-run.

**[emulator] Android 17 boot**

| Attempt | Result |
|---|---|
| `aosp_atd` API 37, multi-threaded TCG, 4 host cores | The system_server watchdog killed system_server at 00:04:06 UTC, still in `startOtherServices`. The main thread was blocked in `UiModeManagerService.onBootPhase` → `ActivityTaskManagerService.updateConfiguration` for over 60 s. logcat shows `*** GOODBYE!` and `Exit zygote because system server (pid 752) has terminated`. |
| Lengthen the watchdog | No effect. `-prop ro.hw_timeout_multiplier=8` did not reach the guest. The global setting `system_server_watchdog_timeout_ms` did not prevent the kill. `adb remount` hung in `gsid`; after a reboot, verity was still enforcing and `/` stayed read-only, so `build.prop` could not be edited. |
| Hold a debugger on system_server | The Watchdog doesn't kill while `Debug.isDebuggerConnected()` is true. A JDWP handshake alone did not count: the first kill above happened with it attached. The second attempt sent real JDWP commands to the restarted system_server (pid 1216), which answered `VirtualMachine.Version` at 00:07:48. At 00:08:00 the watchdog was already dumping stacks (signal 3), and at 00:08:02 system_server crashed with SIGSEGV (fault address 0x38, thread `Thread-3`). Zygote exited at 00:08:42. |
| Stop | The emulator was shut down at 00:11 UTC. No `settings` service was available to confirm the timeout setting, and logcat never showed `Watchdog timeout updated`. A runner with KVM or the physical device is needed; see Blockers. |

**Decisions**
- Engine tests stay dependency-free `main()` suites, so `tools/verify.py` can still compile them with javac alone.
- Device tests in this container use the API 37 `aosp_atd` image. Issue 13 still requires the physical S26.
- The base channel's merged manifest contains only androidx.core's signature-level `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`. The plan's permission table now says so.
- Publication: on 2026-12-04 the maintainer created the public repository `Zfkirke0109/Galaxy-Guard` for this work. Pushing `main` turns on the existing `daily-candidate.yml` schedule (04:23 UTC). That job is read-only and keeps its artifact for 14 days. It can be paused under Actions → Daily indicator candidate → Disable workflow.
- App name: "Galaxy Guard" is a maintainer decision. "Galaxy" is a Samsung trademark, so check it before using it as a store listing name. The `applicationId` and label are unchanged.

### 2026-12-05 · Issue 03, checkpoint 3

**CI (ef64e30).** `android.yml` also runs `:app:testDebugUnitTest` and `:app:assembleDebugAndroidTest`, so `ScanControllerTest` runs in CI and a broken `DocumentScanTest` build fails it. `test_ci_runs_the_app_unit_tests_and_builds_the_device_tests` failed first, then passed. Locally with JDK 17: 10 `ScanControllerTest` tests, 0 failures; lint 0 errors, 5 warnings; `tools/verify.py` 39 Python tests, 69 Java checks.

**Issue 03: update trust root (done on the host; device runs blocked)**

| Step | Commit | Result |
|---|---|---|
| 03.1 vectors | 979a9de | `publisher/release/tuf_vectors.py` generates 12 vectors (14 steps: 5 accept, 9 reject) from deterministic Ed25519 test keys and fixed dates, checked in under `publisher/release/vectors/`; 7e2209f added the thirteenth, `root_rotation_withheld_after_restart` (16 steps: 6 accept, 10 reject). python-tuf 7.0.1 `ngclient` is the reference. `tests/test_tuf_vectors.py` has 4 standard-library tests and 2 that need the hash-locked `publisher/release/requirements.txt`. CI installs that set and makes a skip fail (`TUF_REFERENCE_REQUIRED=1`). |
| 03.2–03.3 bridge | 7e2209f | `native/tuf-bridge`: tough 0.24.0 without default features and jni 0.22.4, behind one JNI call. Every download goes through the app's Java fetcher. `:update:test` runs every vector through the host library: 16 of 16 steps match python-tuf. `RestartRollbackTest` repeats the three restart vectors with a new JVM per step. Testing found three things the bridge must add (persisted-root anchor, canonical names, the transport flag); see the decision record. |
| 03.4 Android | f0f71ce | NDK 28.2.13676358 for API 28. arm64-v8a and x86_64 are 16 KiB-aligned (four LOAD segments at 0x4000), need only `libdl.so` and `libc.so`, and carry a SONAME (`build.rs`). Added `tools/check_elf_alignment.py` and `ElfAlignmentTests`. With `opt-level = "z"`, arm64 is 2,755,624 bytes against 4,485,792 at opt-level 3. Two arm64 builds from separate target directories were byte-identical. |
| 03.6 conformance | 744cfb1 | The upstream suite the baseline names: [tuf-conformance](https://github.com/theupdateframework/tuf-conformance) at `bb7eb05`, through `ConformanceClient`. 119 tests: 90 passed, 29 strict expected failures with their causes in `update/conformance/tuf-bridge-client.xfails` and the decision record. `refreshAndFetch` now takes a list of target names checked against one refresh; `severalTargetsShareOneRefresh` and `anEmptyTargetListOnlyRefreshes` failed first (compile errors against the old API), then passed. CI runs the upstream action, pinned by commit. |
| 03.5 decision | this checkpoint's commit | `docs/Update_Client_Decision.md`: library, version, licenses, features exercised, results, constraints for the feed, ABIs, sizes, memory, rejected alternatives, open items. |

Gate at 744cfb1 (JDK 21 unless noted):
- `python3 tools/verify.py`: 49 Python tests (1 skipped without python-tuf), 69 Java engine checks in 9 tests.
- `TUF_REFERENCE_REQUIRED=1 python -m unittest tests.test_tuf_vectors` in a venv from `publisher/release/requirements.txt`: 6 tests passed.
- `cargo test --locked` in `native/tuf-bridge`: 2 passed.
- `./gradlew :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed:
  - `:update:test` ran 11 tests: `TufBridgeVectorTest` 8, `RestartRollbackTest` 1, `ConformanceClientTest` 2. `ScanControllerTest` ran 10. No failures.
  - Lint: 0 errors, 5 warnings, the same as before.
- tuf-conformance: 90 passed, 29 xfailed, 23.5 s.
- `cargo-audit` 0.23.0, RustSec database commit 7720381b (2026-12-05): no advisories for the 143 crates in `Cargo.lock`.

APK checksums:
- Debug APK from a clean build (`:app:assembleDebug --rerun-tasks`): SHA-256 `25cde1e70e7c1a2e7be77838928fca942bbf3cb3bd0d15a30a08e1d4ec454af1`. A clean build of a90b65e in a separate worktree gave the same hash, with all 91 entries equal; app and engine sources have not changed since.
- The `327e8aa9…` recorded at a90b65e, and `46d51a55…` from this checkpoint's incremental gate, came from incremental builds. In this gate the dex tasks were up to date from an earlier JDK 17 build while the APK was repackaged under JDK 21. Checksums from now on come from clean builds.
- Test APK: `fa7b7765f37b290a6181839e2aee85ed03f4e6c2c14d151c550d52d55f59022f`, unchanged.

Commands:
```bash
# Android libraries (rustup target add aarch64-linux-android x86_64-linux-android first)
NDK=$ANDROID_HOME/ndk/28.2.13676358; TC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
for t in aarch64 x86_64; do T=$t-linux-android; U=$(echo $T | tr 'a-z-' 'A-Z_'); L=$(echo $T | tr '-' '_'); export CC_$L=$TC/${T}28-clang CXX_$L=$TC/${T}28-clang++ AR_$L=$TC/llvm-ar CARGO_TARGET_${U}_LINKER=$TC/${T}28-clang; done
(cd native/tuf-bridge && cargo build --release --locked --target aarch64-linux-android --target x86_64-linux-android)
python3 tools/check_elf_alignment.py native/tuf-bridge/target/{aarch64,x86_64}-linux-android/release/libtuf_bridge.so

# Upstream conformance suite (faketime must be installed)
git clone https://github.com/theupdateframework/tuf-conformance && git -C tuf-conformance checkout bb7eb058854f3086f9ea06e0c80a716147641093
python3 -m venv conformance-venv && conformance-venv/bin/pip install "securesystemslib[crypto]==1.6.0" tuf==7.0.1 pytest==9.2.0 pytest-json-report==1.5.0
./gradlew :update:conformanceClient
(cd tuf-conformance && ../conformance-venv/bin/pytest tuf_conformance --entrypoint "$REPO/update/build/conformance/tuf-bridge-client")
```
Here `$REPO` is the absolute path of this checkout, with the clone and venv beside it. At 744cfb1 the arm64 library was 2,762,952 bytes (`86538a27…`), x86_64 3,270,440 bytes (`cb5cba21…`). Both passed the alignment check, and a second arm64 build matched.

**Decisions**
- tough 0.24.0 through the bridge is the trust implementation for issue 06. Online activation stays off until issue 06's round trip passes and the bridge has run on API 28 and 37.
- The bridge is built with `opt-level = "z"`. It verifies a few signatures and hashes one catalog per update, so the 39% smaller library wins.
- One call returns several targets from one refresh, because issue 06 needs a catalog and its record files from one trusted state.
- Feed rules for issue 06, from the conformance results: Ed25519 keys, a sha256 for every target, flat target names, no delegations, strictly increasing timestamp versions.
- Packaging the library, and adding the cross-build and alignment check to CI, move to issue 06, where the library is first packaged.
- Reporting tough's nested-name URL and equal-version timestamp behavior upstream is a maintainer decision (public posting).

**Blockers**
- Physical Galaxy S26 Ultra (Android 17): the DroidBridge connector returns HTTP 503 (retried on 2026-12-05 at about 00:47 UTC, still 503) and no Remote Control computer is attached. Physical-device results remain open for issues 01, 02 and 13.
- API 37 emulator: under software emulation without KVM, the system_server watchdog kills the boot. Both debugger-hold attempts failed (checkpoint 2). A runner with KVM, or the physical device, removes this blocker.
- Pull request: GitHub refused to create it from this session (403 "Resource not accessible by integration"). Pushing works. See the resume point.
- `api.github.com` is blocked in this container, so `publisher/build_feed.py --latest` and `--revision` cannot run here, and GitHub Actions results cannot be read. GitHub Actions can run the publisher, and the pinned CSV can be replayed locally.
- Bridge runs on API 28 and API 37 (issue 03 acceptance) are part of the device and emulator blockers above.
- Maven Central intermittently answers HTTP 429. Builds here use a retry wrapper, with `--max-workers=1` or Gradle's repository retry properties (`-Dorg.gradle.internal.repository.max.retries=12 -Dorg.gradle.internal.repository.initial.backoff=1500`).

### 2026-12-05 · Issue 05, checkpoint 4

**Test harness.** Robolectric 4.18.1 runs the app's JVM tests on the Android 17 platform jar (`android-all-instrumented` `17-robolectric-16653203-i7`). The tests use Android's own `SQLiteDatabase` and `SQLiteOpenHelper` over Robolectric's native SQLite and real files. That jar is Java 21 bytecode (class file version 65). The app's test tasks therefore use a JDK 21 toolchain launcher while the build keeps its own JDK. CI passes `-Porg.gradle.java.installations.fromEnv=JAVA_HOME_21_X64`. Robolectric downloads the 249 MB platform jar from Maven Central on first use. Version 4.18.1 is the latest stable release, and it already supports SDK 37.

**Issue 05: production evidence store (done on the host; device runs blocked)**

| Step | Commit | Failing test first | Result |
|---|---|---|---|
| 05.1 schema v2, generation 1 | 4093c19 | `GenerationMigrationTest`: a compile error, then 3 failures against stubs (no active generation, no database file) | `EvidenceStore` creates `noBackupFilesDir/evidence.db` at schema v2 with WAL, foreign keys and versioned migrations. `BundledSeed` imports the canonical list and `provenance.json` as generation 1. Generation 1 holds exactly the 3,228 rows of the v1 file, under canonical digest `3544e17a…`. It answers after a restart without a second import. The lookup plan is `SEARCH artifact_evidence USING PRIMARY KEY (generation=? AND sha256=?)`. |
| 05.2 importer | 4093c19 | `GenerationImporterTest`: 8 of 9 failed against an importer without checks; the happy path passed | Metadata is checked before any record is read. Records must be canonical. Count and digest must equal the signed values. Activation happens in the import transaction. Replays, stale and conflicting generations are handled. A read failure, a process death, low free space and SQLITE_FULL each leave generation 1 active and answering. |
| 05.3 withdrawals, pins | 0726aaf | `SourceWithdrawalTest` (3) and `ReaderPinningTest` (4): 5 failed. 2 passed from the start (queries name their generation; WAL readers have their own connections); they now guard collection | An alternate source keeps a digest one source withdraws. A source that lists what it withdraws is refused. A reader keeps its generation across an activation. Retired generations are deleted after activation and at open once no reader holds them. Lookups answer while an import is writing. |
| 05.4 app | 0726aaf | `StoreLookupTest` (4), `AppEvidenceTest` (2): 6 failed against stubs. One failed only on a wrong byte count; it now also requires a complete scan before the multi-source import | `ThreatScannerApp` holds one store per process. `StoreLookup` maps the pinned generation onto the engine. Both harmless fixtures run through `DocumentScan` against generation 1: SELF_TEST and NO_KNOWN_MATCH, stamped `echap@4261561`, 3,228 indicators, generation 1. The starter's seed copy is deleted on upgrade. `SeedIndex` is removed, and the APK no longer packages `indicators.sqlite`. |

The process-death test copies `evidence.db` and its WAL halfway through the import transaction, after 30,000 of 40,000 records. The WAL was empty when the import started and held uncommitted pages at the copy. Opening the copy is what a restart after a kill sees. SQLite ignored the uncommitted pages, generation 1 answered, and a fresh import of generation 2 then activated. Killing a real process on a device belongs to the device matrix (issue 13).

The full-disk test limits the database to 8 pages above its size with `PRAGMA max_page_count`. SQLite rolled the whole transaction back by itself. Android's `endTransaction()` then failed with "cannot rollback - no transaction is active" and hid the original `SQLiteFullException`. `EvidenceStore.write` now reports the original exception, and the import returns `Deferred(LOW_SPACE)`.

Gate at 0726aaf:
- `python3 tools/verify.py`: 49 Python tests (1 skipped without python-tuf), 69 Java engine checks in 9 tests.
- `./gradlew :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug` passed with JDK 21. It passed again from scratch (`--rerun-tasks --no-daemon`) with Gradle on JDK 17 and the test JVM found through `JAVA_HOME_21_X64`, as CI runs it.
  - 46 JVM tests, no failures. The app ran 35: `ScanControllerTest` 10, `GenerationImporterTest` 9, `GenerationMigrationTest` 3, `ReaderPinningTest` 4, `SourceWithdrawalTest` 3, `StoreLookupTest` 4, `AppEvidenceTest` 2. `:update` ran 11.
  - Lint: 0 errors, 7 warnings. The two new ones are `UsableSpace` on the importer's free-space probe; see the decisions.
- The APK's assets are `echap.sha256` and `provenance.json`.

APK checksums:
- Debug APK, two clean builds with JDK 21: `505c892d20a9ecf05898b762826652f17de2e48b632fd0c1ba63f55affcea9f4` both times, 7,840,222 bytes. A clean build with Gradle on JDK 17: `e00db9d2a3ffe97f477c4fddd7970c3f2824b1beffb329ec3cb543cd68964f2c`.
- Test APK: `fa7b7765…`, unchanged; the instrumented test sources did not change.

Commands:
```bash
./gradlew :app:testDebugUnitTest --tests 'com.zfkirke0109.threatscanner.data.*'
JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64 JAVA_HOME_21_X64=/usr/lib/jvm/java-21-openjdk-amd64 ./gradlew --no-daemon -Porg.gradle.java.installations.fromEnv=JAVA_HOME_21_X64 :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug --rerun-tasks
./gradlew :app:assembleDebug --rerun-tasks && sha256sum app/build/outputs/apk/debug/app-debug.apk
```

**Decisions**
- Generation 1 comes from the canonical list and `provenance.json`, through the importer that will import feed generations, not from the v1 SQLite file. The canonical digest is checked over the bytes read. The bundled seed's generation digest is the SHA-256 of `provenance.json`.
- Every row carries its generation. The active generation is the high-water mark: an import must name a higher generation, or the same generation with the same digest (a no-op).
- The publisher applies withdrawals. The client refuses a generation that contradicts its own withdrawal and keeps the records for explanations; issue 11 annotates earlier findings.
- Pins are counted in memory per store, so the app keeps one store per process (`ThreatScannerApp`). Collection runs after activation and at open, so a retired generation can stay until the next import or start.
- The free-space check uses `File.usableSpace`, which ignores cache the system could clear, so it may defer an import that `StorageManager.allocateBytes` could make room for. Issue 06 reserves download space and should move both checks to `StorageManager`.
- Reports still name one source. A generation with several sources is unavailable to scans until the evidence policy (issue 10) defines combined reports. The feed has only `echap` until then.
- Schema v2 implements part of the source relation (ID, revision, upstream date, count), plus generation and activation, artifact evidence and withdrawals. Issue 06 adds the catalog's per-source fields before a release ships v2. Package identity, review rules and scan evidence come with issues 09–11 as later migrations.

**Blockers**
- The 05.4 acceptance names `DocumentScanTest`. It compiles at 0726aaf but has not run; it needs the device or emulator, blocked as in checkpoint 3. `StoreLookupTest` runs the same fixtures through the engine path on the JVM.
- The other blockers are unchanged from checkpoint 3.

### 2026-12-05 · Issue 06, checkpoint 5

**Issue 06: signed feed round trip (done on the host; device runs blocked)**

| Step | Commit | Failing test first | Result |
|---|---|---|---|
| 06.1 catalog and signing | a622b04 | `tests/test_build_catalog.py` and `tests/test_sign_feed.py` failed on the missing modules. With the signer written, the fixture test still failed (1 of 9) until the fixtures were generated | `publisher/release/build_catalog.py` (standard library) writes `catalog.json` and the record targets it names. `seed/catalog.json` is generation 1 and rebuilds byte for byte. `publisher/release/sign_feed.py` signs a consistent-snapshot repository with one targets role, a sha256 for every target and no delegations, and refuses an older generation or a changed equal one. Keys come through securesystemslib signer URIs; `keys` writes ephemeral keys into a new 0700 directory. `fixtures` writes the nine-step feed below with seeded test keys, and python-tuf reaches every planned outcome. |
| 06.2 failure kinds | 6a3fb7d | `TufBridgeVectorTest`: 3 of 10 failed. `trustedExpiry` was missing, and both `timestamp_expired` and a backward clock came back as `rejected` | Expired trusted metadata is `expired`, and a clock behind the datastore's last known time is `clock`. A failed fetcher still decides first. `trustedExpiry` and `trustedUntil` read what tough persisted after verification; the app shows this as "verified until". tuf-conformance afterwards: 90 passed, 29 expected failures, as before. |
| 06.3 catalog model | 0d66c4e | 5 of 30 app tests failed: `CatalogTest` 3, `GenerationImporterTest.metadataIsCheckedBeforeAnyRecordIsRead`, and `SourceWithdrawalTest.withdrawalMetadataIsChecked` (a blank reviewer activated) | The importer takes a generation as `catalog.json` describes it. The store keeps each source's input digest, license, attribution, upstream link, transformation notice, scope and independence group, and the generation's data date. `Catalog.parse` takes only values of the expected type, refuses a newer schema or reader as unsupported, and requires flat, distinct target names. Generation 1 is imported from `seed/catalog.json`, so its digest is that file's SHA-256, `77b05988d4a5b7e360a5be667c6083c391698fba900b1fa130ca2deea32dffad`. The APK's assets are now `catalog.json` and `echap.sha256`. |
| 06.3 client | 3324aab | The new tests did not compile against the earlier API (`Refused`, `VERIFICATION_FAILED`). Once they passed, three planted bugs each failed the tests aimed at them, 4 of 22: expired metadata deferred instead of rejected, no catalog comparison between the two refreshes, and redirects followed | `UpdateRepository`, `TufTrustedRepository` and `HttpsFetcher`; see the decision record's [client section](Update_Client_Decision.md#the-apps-client-issue-06). `HttpsFetcherTest` 9, `UpdateRepositoryTest` 10 and `SignedUpdateRoundTripTest` 3, over local HTTPS with a throwaway certificate. `tests/test_fixture_isolation.py` fails if a fixture key ID, public key or the fixture host appears in `app/src/main`, the debug or release source sets, or the seed. A one-off search of the unpacked debug and test APKs at 9539368 found none either. |
| 06.4 packaging | 9539368 | `test_reader_one_limits` failed on the missing generation limit. Before the path remap, the two libraries embedded 174 absolute paths from this machine | `:app:tufBridgeAndroid` cross-builds both ABIs, checks 16 KiB alignment and packages them uncompressed. `-PtufBridge=off` leaves them out. CI installs the NDK and the Rust targets and runs `zipalign -c -P 16`. `TufBridgeOnDeviceTest` is built but has not run. `build_catalog.py` refuses a generation over 32 MiB of record files. |

`SignedUpdateRoundTripTest` keeps one TUF datastore and one evidence store across the nine fixture steps, as a phone would across days:

| Step | Served | Result |
|---|---|---|
| 1 | generation 2 | `Activated(2)`, data as of 2026-12-01, verified until 2099-12-31 |
| 2 | generation 3 with an altered record file | `Rejected(VERIFICATION_FAILED)`. A reader pinned during the attempt kept answering from generation 2 |
| 3 | the same state, intact | `Activated(3)` |
| 4 | generation 3 under newer metadata | `AlreadyCurrent(3)` |
| 5 | generation 4, withdrawing the test indicator | `Activated(4)`. The digest no longer matches, and the withdrawal with its reason and reviewer is kept |
| 6 | generation 3 again | `Rejected(STALE)` |
| 7 | a different generation 4 | `Rejected(CONFLICT)` |
| 8 | generation 5 under an expired timestamp | `Rejected(METADATA_EXPIRED)`; generation 4 stays active with its data date |
| 9 | generation 5 under valid metadata | `Activated(5)` |

The same class also checks two more cases. A connection reset on a record file gives `Deferred(TRANSPORT)` and leaves generation 1 active, and the next attempt activates generation 2. A datastore whose last known time is in 2999 gives `Deferred(CLOCK)`.

Gate at 9539368, from scratch (`--rerun-tasks`) with JDK 21:
- `python3 tools/verify.py`: 71 Python tests (10 skipped without python-tuf), 69 Java engine checks in 9 tests.
- In a venv from `publisher/release/requirements.txt`, `TUF_REFERENCE_REQUIRED=1 python -m unittest tests.test_tuf_vectors tests.test_sign_feed tests.test_build_catalog tests.test_fixture_isolation`: 28 tests passed, none skipped (vectors 6, signing 9, catalog 10, isolation 3).
- `./gradlew :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed:
  - The app ran 62 JVM tests and `:update` ran 13, with no failures. The app adds `CatalogTest` 5, `HttpsFetcherTest` 9, `UpdateRepositoryTest` 10 and `SignedUpdateRoundTripTest` 3 to checkpoint 4's 35. `:update` adds 2 bridge tests to 11.
  - Lint: 0 errors, 7 warnings, the same as checkpoint 4.
- `zipalign -c -P 16 4` accepted the debug APK.

Artifacts at 9539368 (clean builds, JDK 21):
- Debug APK: SHA-256 `9bfe92db0be4bbf72570ce0ce5ba91afd14dfe6f5d8c74983b0ef9e58937489c`, 13,917,756 bytes, the same from two clean builds. With `-PtufBridge=off` it is 7,888,339 bytes, so the libraries add 6,029,417 bytes.
- Test APK: SHA-256 `d298e1193a80152190da2692afa6989d40aee7be743759b86feb14bb9a1003fb`.
- `lib/arm64-v8a/libtuf_bridge.so`: 2,756,168 bytes, `3913a3b011f9c8c3f37ceb5b49dbb7bcbf7d9b9d524e7cf5c5fddb1f145af1f2`. `lib/x86_64/libtuf_bridge.so`: 3,256,744 bytes, `fe79a81db2b5ba284a81bfc0df34b314c7bd2ce27a29e0429a13f4972fec9c28`. A rebuild from another directory, with a new target directory, gave the same two hashes.
- The sizes in the 9539368 commit message (7,916,391 and 13,951,636 bytes) came from incremental builds. The values above are from clean builds.

Commands:
```bash
python3 -m venv venv-tuf && venv-tuf/bin/pip install --require-hashes -r publisher/release/requirements.txt
TUF_REFERENCE_REQUIRED=1 venv-tuf/bin/python -m unittest tests.test_tuf_vectors tests.test_sign_feed tests.test_build_catalog tests.test_fixture_isolation
./gradlew :app:testDebugUnitTest --tests 'com.zfkirke0109.threatscanner.updates.*'
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
"$ANDROID_HOME/build-tools/36.0.0/zipalign" -c -P 16 4 app/build/outputs/apk/debug/app-debug.apk
./gradlew --rerun-tasks :app:assembleDebug -PtufBridge=off
```

**Decisions**
- The client keeps verified record files in memory instead of staging them in app-private storage. A reader-1 generation holds at most 32 MiB of record files; the client checks this before downloading them, and the publisher refuses to build more. Nothing unverified reaches the disk, and a killed process leaves nothing to clean up. A later reader with larger generations needs streamed staging.
- Each update needs two refreshes. The first fetches only the catalog, so a stale, conflicting, already active or oversized generation costs one small download. The second fetches the catalog with all its record files against one trusted state. A catalog that changes between them is read again once, then deferred.
- Expired metadata is rejected, not deferred: retrying cannot help until the publisher signs again. A backward clock is deferred, because the device can fix it.
- Schema v2 was changed in place, because it has not shipped. Debug builds from 4093c19 to 6a3fb7d have to be uninstalled or have their data cleared; see the resume point.
- Generation 1's identity is now the SHA-256 of `seed/catalog.json`, the bytes the feed signs, instead of `provenance.json`.
- `org.json` accepts some input that strict JSON refuses, such as single quotes, comments and unquoted names. Only an authenticated catalog reaches the parser, so this is accepted. The parser's own checks still enforce the expected types.
- `-PtufBridge=off` keeps a build without Rust or the NDK possible; that APK has no update path.
- Moving the free-space checks to `StorageManager` stays open. It needs a device to verify, and it is tracked with issue 07.
- The app's strings still name Échap as the only source, and the report does not show the data date. Issue 07 shows the data date and the verified-until time. Source names and credits for several sources come with the evidence policy (issue 10).

**Blockers**
- `TufBridgeOnDeviceTest`, `DocumentScanTest` and the fixture test need a device or an emulator with KVM, as in checkpoint 3.
- The CI changes for issue 06 (the NDK, the Rust targets, the zipalign check and the python-tuf suites) have not been observed on GitHub Actions, because `api.github.com` is blocked here.
- The other blockers are unchanged from checkpoint 3.
