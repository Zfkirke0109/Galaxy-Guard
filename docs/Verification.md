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
