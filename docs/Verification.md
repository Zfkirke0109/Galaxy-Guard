# Verification at handoff

**Date:** December 4, 2026. The results below apply to this source snapshot. Independent malware accuracy, a signed client refresh and an Android device build have separate acceptance tests in the implementation plan.

| Check run | Observed result |
|---|---|
| `python3 tools/verify.py` | 23 Python tests passed. The portable Java engine compiled and all 12 Java checks passed. |
| `python3 tools/scan.py fixtures/self-test.txt` | `TEST_MARKER`. Evidence source is the project's harmless self-test. File SHA-256 is `67dab3537b6f269fb8029636396f76ccfb0743f25ab7cde350e1b0d52ebacb07`. |
| `python3 tools/scan.py fixtures/ordinary.txt` | `NO_KNOWN_MATCH` from a completed whole-file lookup. |
| Metadata-only lookup of a published digest | `SOURCE_LISTED` with digest-only coverage and the pinned Échap revision. All 3,228 sorted canonical hashes matched the SQLite rows. |
| Rebuild from the actual pinned source CSV | 3,228 upstream rows, 3,228 unique valid SHA-256 values. Raw CSV digest `15012b7c5746d90d3bcf49638569dc01eba5faff00ec64c7c803cbc79a54352f`. Canonical digest `3544e17a80e5a7b8e8432ddcd3f6eb5b2fa1830bd045fcf7f93e1cfbf14224c7`. |
| Database structure | SQLite integrity and foreign-key checks passed. The query plan used an indexed search for an exact digest. |
| Candidate builder | Local replay used the actual pinned upstream CSV. Tests exercised deterministic logical normalization, empty/malformed input rejection, fixed revision selection in the scheduled entry point and a failed poll, using a fake network transport for those scheduling tests. |
| Evaluation tool | Fixed observations verified denominators, independent coverage and alerts, partial results, zero denominators and Wilson bounds. The shipped example is synthetic. |
| Platform inputs | The checked Gradle 9.5.0 wrapper JAR matched its published SHA-256. Distribution checksum is pinned. Source XML and both workflow YAML files parsed. |

Host tooling was Python 3.12.16, SQLite 3.53.1 and OpenJDK 21.0.13.1. This host included the Java compiler module and omitted JDK historical API signature tables. The Java tests compiled with source and class targets set to 17 against the host runtime. A full JDK installation runs the verifier with `--release 17`.

The Android SDK and an emulator were unavailable on the handoff runner. The Kotlin/Android build, merged manifest, installed APK, picker behavior and physical S26 tests await execution in an Android environment. The ZIP includes a build workflow and wrapper. The GitHub workflows have not been run on a hosted repository for this project. No production update host, signing identity, client updater, corpus or detection-rate measurement is included. The source archive has a per-file SHA-256 manifest for transfer verification.

## Checks on branch `work/execution`

These ran in a Linux x86_64 container without KVM. Results marked [emulator] come from the API 37 `aosp_atd` image under software emulation, not the physical Galaxy S26 Ultra. The checkpoint log in `docs/Status.md` has the commands and decisions behind each row.

| Date (UTC) | Commit | Check run | Observed result |
|---|---|---|---|
| 2026-12-04 | 3e7bed9 (handoff) | `./gradlew :engine:check :app:assembleDebug :app:lintDebug` | **Failed.** Gradle 9 rejects `:engine:test` because it discovers no JUnit tests. Fixed in a299c83. |
| 2026-12-04 | c0adf9a | `:app:assembleDebug` with JDK 17 and with JDK 21 | Both builds passed. Debug APK SHA-256 `3ccbd357487be7637ccbd0a675b6e10f713711f95f65d36350acd7415a1061c2` (JDK 17) and `8fc54d1542d9e5f7e347da420e3fc54971748f785bb323178424496680c72bc8` (JDK 21). The APKs differ only in `classes2.dex`. |
| 2026-12-04 | c2ce67f | `python3 tools/verify.py`; `:engine:check :app:testDebugUnitTest :app:assembleDebug :app:lintDebug` | Passed: 26 Python tests, 69 Java engine checks in 9 tests. Lint found 0 errors and 5 warnings. Debug APK `aefbd7968e2d41ca7cdad4e1d470870df413e19e91b861fde662195c2acff939` (JDK 21). |
| 2026-12-04 | a90b65e | `python3 tools/verify.py`; the Gradle gate above plus `:app:assembleDebugAndroidTest` | Passed: 31 Python tests (re-run at this commit on 2026-12-05), 69 Java engine checks. Lint found 0 errors and 5 warnings. Debug APK `327e8aa9dab07ddfa3453261ca884d7f388679abd690b14b803a6a1ab1ae4cc8`. Test APK `fa7b7765f37b290a6181839e2aee85ed03f4e6c2c14d151c550d52d55f59022f`. The eight `DocumentScanTest` cases compiled but **have not run**. |
| 2026-12-05 | 4affe13 | `python3 tools/verify.py` | Passed: 38 Python tests, 69 Java engine checks in 9 tests. |
| 2026-12-05 | 4affe13 | Replay of the pinned Échap CSV, run twice into new directories (`--csv … --revision 426156175adc84af7fbdd41486c046f9ecb40436 --source-date 2026-10-20T19:19:33Z`) | The CSV came from `raw.githubusercontent.com` at that commit: 357,917 bytes, SHA-256 `15012b7c5746d90d3bcf49638569dc01eba5faff00ec64c7c803cbc79a54352f`, equal to the seed's `raw_sha256`. Both runs recorded `state: unchanged` with no gates. Their `echap.sha256`, `indicators.sqlite`, `provenance.json` and `diff.json` were byte-identical. The raw, canonical and SQLite digests, the row count and the 3,228 unique hashes equal `seed/provenance.json`. The canonical list is byte-identical to `seed/echap.sha256`. `diff.json` reports 0 added and 0 removed. |
| 2026-12-05 | 4affe13 | Parse `.github/workflows/*.yml` with PyYAML and Ruby's YAML | Both workflows parsed. |
| — | — | [emulator] Fixture test through the system picker, and `DocumentScanTest` | **Not run.** Under software emulation, the system_server watchdog killed the boot, and a debugger-hold workaround ended in a system_server crash. See checkpoint 2 and Blockers in `docs/Status.md`. |
| — | — | Physical Galaxy S26 Ultra, Android 17 | **Not run.** No device connection was available from this container. |
| — | — | GitHub Actions on `Zfkirke0109/Galaxy-Guard` | Not observed from this container, because `api.github.com` is blocked here. |
