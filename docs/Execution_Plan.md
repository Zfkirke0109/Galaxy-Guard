# Android Threat Scanner | Execution plan

**Mode:** PLAN_THEN_BUILD. **Written:** 2026-12-04, before code changes, from the handoff snapshot (local commit `3e7bed9`). **Baseline:** `docs/Implementation_Plan.md` issues 01–14. **Authoritative contracts:** `docs/Detection_and_Accuracy.md`, `docs/Daily_Updates.md`, `docs/Android_and_Release.md`. This plan adds the execution detail those documents leave open. Where the two disagree, the contract documents win and the conflict is recorded under *Rulings* in `docs/Status.md`.

Evidence tags used below and in `docs/Status.md`: **[host]** Linux build runner, **[emulator]** Android Emulator, **[device]** physical phone, **[corpus]** independent labeled evaluation. A claim carries only the tag of the environment that produced it.

## 1. Inventory at handoff

| Area | Implemented | Verified at handoff | Planned | External dependency |
|---|---|---|---|---|
| Android picker + single document scan | `MainActivity`, `ScanViewModel`, `SeedIndex`: SAF `OpenDocument`, 64 KiB streamed SHA-256, 256 MiB cap, 120 s timeout, cancel, interrupted flag | Not built, never run | Typed report, distinct coverage states, resumable state (02) | Android SDK 37, emulator or device |
| Portable digest engine | `engine/…/DigestScanner.java` | 12 self-test checks [host] | `ScanReport`, policy, signer sets, archive reader (02, 09–11) | — |
| Seed data | `seed/indicators.sqlite`, `seed/echap.sha256`, `seed/provenance.json` (3,228 hashes, rev `4261561…`) | Integrity, FK, index plan, digests [host] | App-created evidence store with generations (05) | Upstream CSV for replay |
| Publisher | `publisher/build_feed.py` metadata-only candidate builder, `schema.sql` | 6 unit tests with fake transport [host] | Source ledger, poll record, diffs, gates, withdrawals (04); catalog + TUF signing (06) | Upstream availability; production signers |
| Host tools | `tools/scan.py`, `tools/evaluate.py`, `tools/verify.py` | 23 Python tests [host] | Report parity (02), cohorts/bootstrap/leakage (12) | Licensed corpus (12) |
| Build/CI | Gradle 9.5.0 wrapper, AGP 9.3.0, `android.yml`, `daily-candidate.yml` | Wrapper/distribution checksums, YAML parse [host] | Fixes found in §3; dependency verification, SBOM, reproducibility (14) | Authorized GitHub repository to run workflows |
| Updates | None in app | — | tough-based client, signed feed, WorkManager (03, 06, 07) | Production host and TUF keys |
| Installed apps, APK identity, archives | None | — | 08, 09, 11 | Benign multi-key test APKs (generated locally) |
| Accuracy | Wilson-interval calculator, synthetic example | Arithmetic tests [host] | Evaluation harness (12) | Independent partner corpus |

Preserved unchanged unless a ruling says otherwise: the SAF picker flow, Java digest engine API, Python publisher entry points, SQLite seed bytes, both harmless fixtures, the host test suite, the checked-in Gradle wrapper and both workflows.

## 2. Execution environment for this session

| Resource | State observed 2026-12-04 | Consequence |
|---|---|---|
| Python 3.13.18, OpenJDK 21.0.13.1 with `javac` | Present | `tools/verify.py` uses `javac --release 17`. JDK 17 is not installed; CI uses JDK 17. |
| Android SDK | Installed this session: cmdline-tools 24.0, platform-tools 37.0.3, `platforms;android-37.0` r2, build-tools 36.0.0 and 37.0.0, emulator 37.3.10, `system-images;android-37.0;google_apis;x86_64` r8 | Android builds possible [host] |
| Hardware virtualization | No `/dev/kvm`, no `vmx`/`svm` | Emulator only under forced TCG (`ANDROID_I_WANT_MY_TCG=yes`), slow. No performance claims from it. |
| Physical S26 Ultra | No Remote Control computer listed; Desktop Commander device offline ~97 days; DroidBridge MCP returned 503 | Issue 13 physical tests blocked this session |
| Network | Google Maven, Maven Central (rate limited, 429 bursts), Gradle, PyPI, crates.io, `raw.githubusercontent.com` reachable. `github.com` and `api.github.com` denied by session policy (403) | `build_feed.py --latest` cannot resolve upstream commits here. Pinned-revision CSV fetch from `raw.githubusercontent.com` works. |

## 3. Primary-source verification of changing rules

| Rule | Source checked 2026-12-04 | Finding | Plan action |
|---|---|---|---|
| AGP 9.3 toolchain | AGP 9.3.0 release notes (developer.android.com/build/releases/agp-9-3-0-release-notes) | Max API 37. Gradle min/default 9.5.0. Build Tools 36.0.0. JDK 17. Default NDK 28.2.13676358. | Keep baseline. |
| AGP 9.3 patch fixes | Same page, fixed-issues list | 9.3.2 fixes “AGP 9.3 lint crashes on JDK 17 — NoSuchMethodError: java.util.List.removeLast()” (#522845800). 9.3.3 fixes R8 non-deterministic output (#554586985) and invalid-dex launch crashes (#485558707). | Bump 9.3.0 → 9.3.3 (patch only; same Gradle/BT/JDK). The CI recipe runs `lintDebug` on JDK 17. |
| Latest AGP | Google Maven metadata | Stable 9.5.3; 9.3.3 available | Stay on 9.3.x. A minor-version bump is a maintainer decision. |
| Android 17 compile/target | developer.android.com/about/versions/17/setup-sdk | `compileSdk = 37`, `targetSdk = 37`. | Unchanged. |
| SDK package names | Google SDK repository `repository2-3.xml`; `sdkmanager` run | API 37 ships as `platforms;android-37.0` (also `37.1`, `37.2`). `sdkmanager "platforms;android-37"` prints “Package platforms/android-37 not found.” and exits 0. | Fix `android.yml`, README and the Android guide to `platforms;android-37.0`. |
| Gradle 9 test discovery | Observed `:engine:check` failure | Gradle 9.5 fails a `Test` task that has sources but discovers no tests. The engine uses a dependency-free `main()` self-test. | Disable the empty JUnit task explicitly. `engineSelfTest` remains the engine gate. |
| Play target API | support.google.com/googleplay/android-developer/answer/11926878 | From 2026-08-31 new apps and updates must target API 36+. | `targetSdk = 37` satisfies it. |
| Package visibility | support.google.com/googleplay/android-developer/answer/10158779 | `QUERY_ALL_PACKAGES` permitted uses include antivirus apps, subject to the Permissions Declaration Form. Core purpose must require broad visibility. | Keep it out of the base manifest. Add only in a separate reviewed `inventory` flavor (08). |
| Android developer verification | developer.android.com/developer-verification | Protections began 2026-09-30 in Brazil, Indonesia, Singapore and Thailand on certified devices; global rollout 2027. Open-source registry path exists. | Maintainer decision before any public APK distribution (14). |
| TUF client candidates | crates.io, PyPI, Maven Central | `tough` 0.24.0 (2026-07-10, MIT OR Apache-2.0) always depends on `aws-lc-rs`, `rustls`, `tokio`. python-tuf 7.0.1 (2026-09-02, needs `securesystemslib~=1.0`, `urllib3~=2.0`). sigstore-java 2.4.0 embeds a TUF client but ships gRPC, netty-shaded, OAuth/Jetty and protobuf at runtime and no standalone TUF artifact. | Spike `tough` via JNI (03). python-tuf for the publisher and as the reference verifier of test vectors. |
| Storage the system reclaims | AOSP `main`, read 2026-12-06: `services/core/java/com/android/server/storage/DeviceStorageMonitorService.java` and `core/java/android/os/storage/StorageManager.java` (android.googlesource.com) | The low-storage threshold is the lesser of a percentage of the volume and `DEFAULT_THRESHOLD_MAX_BYTES`, 500 MiB, unless settings override them. Below 150% of the threshold the service clears cached data back up to 200%. | Issue 09.5's private copy stops below 768 MiB free and measures with `getUsableSpace`, not `getAllocatableBytes`. |
| Package names Android accepts | AOSP `main`, read 2026-12-06: `core/java/android/content/pm/parsing/FrameworkParsingPackageUtils.java`, `validateName` | Segments of ASCII letters, digits and underscores, each starting with a letter; at least one dot; at most 223 characters; a valid file name. | Issue 09.5 shows an APK's package name only when it passes the same rule. |
| AndroidX | Google Maven metadata | activity 1.13.0, lifecycle 2.11.1, core 1.19.1, work 2.12.0, test core/runner 1.7.0, ext-junit 1.3.0, espresso 3.7.0, uiautomator 2.4.1, apksig 9.3.3 | Add only what an issue needs. Keep existing pins unless a fix requires a bump. Issue 09.2 added apksig at 9.5.3, the latest stable release on 2026-12-05: it verifies hostile input, and as a runtime library it does not follow the AGP version. |

## 4. Architecture

```
app (Kotlin, Android)         engine (Java 17, no dependencies)        publisher (Python 3.10+)
├─ MainActivity / ScanViewModel ── DocumentScan → ScanReport          ├─ build_feed.py   candidates, poll, diff, gates
├─ ui/ReportText (localized)    ├─ DigestScanner                      ├─ sources.json     source registry
├─ data/EvidenceStore            ├─ report/ Verdict, Coverage, ...     ├─ withdrawals.json
│   GenerationImporter, schema   ├─ identity/ SignerSet               └─ release/ build_catalog.py (catalog + TUF)
├─ updates/ TrustedRepository ──── native/tuf-bridge (Rust, tough, JNI)    tuf_vectors.py (test vectors)
│   UpdateRepository, Worker     ├─ policy/ EvidencePolicy, rules     tools/ scan.py, evaluate.py, verify.py
├─ packages/ InstalledArtifacts  └─ archive/ ArchiveReader            tests/ host suite
└─ files/ TreeScanner
```

Design rules carried from the contracts:

1. **Single decision point.** The engine maps evidence plus coverage to a `ScanReport`. Kotlin renders it and never re-decides a verdict. `tools/scan.py` emits the same field names for parity tests.
2. **Coverage is independent of verdict.** An incomplete whole-file read never has a digest verdict, and no prefix digest reaches a lookup. A finding with partial coverage keeps both.
3. **Data is data.** Provider names, MIME types, file names, manifest text, rule labels and upstream rows are never executed or used as format proof. Downloaded rules select only bounded operations compiled into the app.
4. **One writer.** Imports and activations pass through one in-process coordinator. The activation transaction checks generation and digest, so a replay from another process is a no-op.
5. **Readers pin a generation.** A scan reads the active generation ID once and queries only that generation until it completes.
6. **Updates fail closed.** Until issue 06 passes with a configured root, the update path is compiled behind `BuildConfig.UPDATES_ENABLED=false`. Release builds keep it false until the maintainer supplies production trust roots.

## 5. Data contracts

| Contract | Version | Producer → consumer | Key fields and invariants |
|---|---|---|---|
| `ScanReport` | 3 | engine → app UI, `tools/scan.py` JSON | `verdict` ∈ {SELF_TEST, REVIEW, HIGH_CONFIDENCE, NO_KNOWN_MATCH, NONE}; `coverage` ∈ {COMPLETE, PARTIAL, INCOMPLETE}; `reason` (INCOMPLETE/PARTIAL only) ∈ {CANCELLED, TIMED_OUT, OVERSIZE, ACCESS_DENIED, READ_ERROR, STALLED, UNAVAILABLE, DATABASE_UNAVAILABLE, INTERRUPTED}; `sha256` only when COMPLETE; `database` {source, revision, source_date, count, generation}; `evidence` [{source, evidence_id, strength, category, explanation, review, confirmed}] (v3, issue 10.4): `explanation` a rule's plain text or null, `review` {reviewer, group, date, promotes} or null, and `confirmed` true only on an exact file or a release labelled `malware` or `surveillance-associated` whose review promotes it; `flags` ⊆ {WITHDRAWN, DISAGREEMENT, SET_ASIDE, EXCEPTED}, the evidence table's (v2, issue 10.3): DISAGREEMENT only on a REVIEW with both sides as evidence, EXCEPTED only on REVIEW or HIGH_CONFIDENCE, none when INCOMPLETE; `rules` the revision of the rule set the file was checked against, null when none was and always when INCOMPLETE (v3). HIGH_CONFIDENCE exactly when some evidence is confirmed. NO_KNOWN_MATCH requires COMPLETE. |
| Canonical hash list | 1 (existing) | publisher → seed/app | Lowercase 64-hex, sorted, unique, LF-terminated ASCII. Identity = SHA-256 of bytes + source revision. |
| `sources.json` | 1 | maintainer → publisher | Per source: id, terms URL, review date, scope, auth, redistribution evidence, attribution template, budgets (bytes, rows, seconds), parser version, independence group, enabled flag, revocation channel. Disabled by default except `echap`. |
| `poll.json` | 1 | publisher → reviewers | `state` ∈ {changed, unchanged, failed}; `source_revision`, `source_commit_utc`, `checked_at_utc`, `candidate`, `gates`. An unchanged poll keeps the original revision and date. A failed poll keeps the last good revision and creates no candidate. |
| `diff.json` | 1 | publisher → reviewers | Added/removed digests vs last **promoted** set; `review_required` with reasons: empty, invalid, removals > 5 %, count change > 25 %, new source. |
| `withdrawals.json` | 1 | reviewers → publisher | `{source, sha256, reason, reviewer, time}`. Withdraws only that record from that source. Another source's record for the same digest survives. |
| `catalog.json` | 1 | publisher → client (TUF target) | schema, generation (monotonic int), min_reader, data_as_of, sources [{id, revision, commit_utc, license, attribution}], counts, target names + SHA-256 of each record file, category policy. Equal generation + equal digest is a no-op. Lower generation, or equal generation with different content, is rejected. |
| Evidence store schema | 2 | app migrations | Tables per Detection contract: `source`, `generation`, `artifact_evidence`, `withdrawal`, `active_generation` (single row), later `package_identity`, `review_rule`, `local_exception`. v1 seed imported as generation 1 at first start after verifying provenance digests. |
| Evaluation CSV | 2 | partner → `tools/evaluate.py` | v1 columns plus optional `cohort` (dev, test), `category` (malware, surveillance, pua), `finding_category`, `cluster`, `sha256`, `first_seen` and `exclusion` (conflict, inaccessible, test-marker, out-of-scope), in any order (issue 12). Truth may also be `unknown`. The known and unseen slices come from the frozen feed's digest lists, not from a column. |
| Evaluation report | 1 | `tools/evaluate.py` → reviewers | `ats-evaluation-report-v1`, described by `evaluation/results-schema.json`, whose every object closes its keys. Counts, denominators, Wilson and cluster bootstrap intervals, settings, gates, the freeze manifest and the SHA-256 of each input. No unit ID, digest, cluster, date of a unit, file name or package. |

## 6. Android permissions and channels

| Channel | Permissions in merged manifest | Added by |
|---|---|---|
| `base` (default, 01–05) | `${applicationId}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` only: an app-private, signature-level permission, not a runtime or user-visible one. Verified in the debug merged manifest at commit c2ce67f. | `androidx.core:core:1.18.0` (used by `ContextCompat.registerReceiver` on older releases) |
| `base` + updates (06–07) | above + `INTERNET`, plus WorkManager's merged `ACCESS_NETWORK_STATE`, `WAKE_LOCK` and `RECEIVE_BOOT_COMPLETED`. The manifest removes WorkManager's `FOREGROUND_SERVICE` and `SystemForegroundService`, because no worker runs in the foreground. | Update client, WorkManager library |
| `inventory` flavor (08, optional) | above + `QUERY_ALL_PACKAGES` | Separate manifest, Play declaration required |

`MergedManifestPermissionsTest` (issue 07) reads the merged manifest of each channel's debug unit-test variant (issue 08). It compares the permissions with this allowlist, where `ChannelPermissions` names the inventory channel's addition, and the exported components with a system-only list. The release manifests are the same without the debug fixture provider; checkpoint 7 inspected both. `tests/test_reference.py` checks the main manifest's declarations and removals, and that only `app/src/inventory/AndroidManifest.xml` requests `QUERY_ALL_PACKAGES`. Both channels show a notice and ask for consent before the first check of installed apps, because Play regards that list as personal and sensitive information. No channel requests all-files access, accessibility, VPN, device admin or notification-listener access.

## 7. Cross-cutting policies

- **Upstream licenses.** Échap data stays CC BY 4.0 with attribution in app, NOTICE, provenance and every derived target. A new source is admitted only after `sources.json` records verified redistribution terms. MalwareBazaar, URLhaus, ThreatFox and VirusTotal stay disabled.
- **Update trust.** Per `docs/Daily_Updates.md` §3–7. The client embeds a root, persists trusted metadata, enforces thresholds, expiry, rollback/high-water and length/hash checks. An HTTPS checksum alone never authenticates data.
- **Migrations.** Every schema change is a versioned migration with a test that starts from the previous shipped schema. A failed import leaves the previous active generation untouched.
- **Concurrency.** Single reader executor for document scans with job tokens. A cancelled or superseded job can never publish. Update work uses unique WorkManager names plus the single-writer coordinator.
- **False positives.** Échap matches are review-level. High confidence requires independently reviewed, in-scope evidence and the policy table (10). Corrections ship as a higher signed generation with withdrawals. A user exception is scoped to an exact hash or package/signer/version and may expire.
- **Test data.** Only project-created harmless files: the two text fixtures, generated benign ZIPs, APKs signed with disposable test keys, synthetic evaluation rows. No live samples are acquired, stored or executed in development, CI or device tests.
- **Privacy.** No analytics, uploads or persistent file inventory. Saved UI state holds verdict, coverage and digest only; never URIs or contents. A future false-positive report previews fields and shares only by explicit user action.

## 8. Issue plans

Each step is one commit on local branch `work/execution`. “Failing test” names the test written first and observed failing.

### Issue 01 · Establish the baseline (depends on —)

**User journey.** A developer extracts the ZIP, runs host verification, builds the debug APK, installs it on an API 37 target and picks both fixtures.

| Step | Change | Failing test first | Command |
|---|---|---|---|
| 01.1 | Record environment, verify `SHA256SUMS`, wrapper and distribution checksums | — (evidence only) | `sha256sum -c SHA256SUMS`, `python3 tools/verify.py` |
| 01.2 | Disable the empty JUnit `:engine:test` and keep `engineSelfTest` in `check`. Add a host test that every engine `*Test.java` is registered with the self-test runner. | `./gradlew :engine:check` fails: “test task did not discover any tests” | `./gradlew :engine:check` |
| 01.3 | AGP 9.3.0 → 9.3.3 | AGP 9.3.0 `lintDebug` on JDK 17 → `NoSuchMethodError List.removeLast()` (reproduce if a JDK 17 is available, else cite release note) | `./gradlew :app:lintDebug` |
| 01.4 | Fix SDK package ID in `android.yml`, README and the Android guide | `sdkmanager "platforms;android-37"` → not found | `sdkmanager "platforms;android-37.0" "build-tools;36.0.0"` |
| 01.5 | Build and record APK digest, `aapt2 dump badging`, merged-manifest permissions, lint counts | — | `./gradlew :engine:check :app:assembleDebug :app:lintDebug` |
| 01.6 | Install on API 37 target, cold launch, pick both fixtures | — | `adb install -r`, `am start -W`, UI automation through the system picker |

**Artifacts.** `app/build/outputs/apk/debug/app-debug.apk` and its SHA-256, lint report, `docs/evidence/01-*.txt`. **Acceptance.** verify exit 0 (23 Python + engine checks), Gradle exit 0, APK exists with recorded digest, lint 0 errors, `am start -W` reports `Status: ok`, self-test fixture shows the marker text, ordinary fixture shows “No known match”. **Exit.** Status entry with commands and counts. **External.** Running `android.yml` on GitHub needs an authorized repository (maintainer).

### Issue 02 · Finish the single-file scan (depends on 01)

**User journey.** Choose a file → progress with Cancel → result with verdict, coverage, full digest, database revision and date. Rotating keeps the scan. Leaving and returning after process death shows “interrupted”. A cancelled, timed-out, oversize, revoked or stalled read shows its own message and no digest.

| Step | Change | Failing test first |
|---|---|---|
| 02.1 | Engine `report/` types (`Verdict`, `Coverage`, `Reason`, `DatabaseIdentity`, `ScanReport`) and `DocumentScan.run(opener, lookup, cancelled, limit)`. `DigestScanner.Stalled` typed exception for zero-length reads. | `ScanReportTest`: each failure class maps to its own reason; INCOMPLETE has no digest; lookup is never called after a failed read |
| 02.2 | `tools/scan.py` emits the ScanReport v1 fields under `report`, alongside the existing `outcome`. Ruling: the top-level `coverage` and `reason` keys already mean the scan scope and a free-text error, so the typed fields are nested instead of renamed. A digest lookup reads no file and prints `report: null`. | `test_report_parity_fields`, `test_stopped_reads_have_their_own_reason`, `test_report_values_match_engine_enums` (Python constants are a subset of the Java enums), `test_cli_prints_the_report` |
| 02.3 | `ScanController` (pure Kotlin state machine: job tokens, timeout, cancel, saved state keys) used by `ScanViewModel`; localized `ReportText` | `ScanControllerTest` (JVM): a superseded or cancelled job cannot publish; timeout → TIMED_OUT; saved busy → INTERRUPTED; saved result restored |
| 02.4 | Instrumented `DocumentScanTest` with a throttled test `ContentProvider`, revocation (provider throws `SecurityException` mid-read), activity recreation | runs on API 37 emulator |

**Commands.** `python3 tools/verify.py`, `./gradlew :engine:check :app:testDebugUnitTest :app:assembleDebug :app:lintDebug`, `./gradlew :app:connectedDebugAndroidTest` (emulator). **Acceptance.** Seven distinct terminal states rendered (marker, listed, no match, and incomplete for cancelled, timed out, oversize, access denied, read error, stalled). No digest or verdict on incomplete. Old jobs cannot replace newer results. **Exit (milestone).** Installable offline single-document scanner.

### Issue 03 · Update trust root (depends on 01)

**User journey.** None visible. Online activation stays disabled until 06.

| Step | Change | Failing test first |
|---|---|---|
| 03.1 | `publisher/release/tuf_vectors.py` (python-tuf Metadata API) generates a disposable repository and named vectors: valid; target signed by wrong role; expired timestamp; timestamp rollback; snapshot/targets mix-and-match; root 1→2→3 rotation with old-threshold and new-threshold failures; unlisted target; length mismatch; hash mismatch | `test_vectors_match_reference`: python-tuf `ngclient.Updater` accepts only the valid cases |
| 03.2 | `native/tuf-bridge` Rust `cdylib` on `tough` 0.24.0 without default features. One JNI entry point: refresh metadata and fetch one target with byte caps through a Kotlin-supplied fetch callback. | Host JVM test loads the x86_64 Linux build and runs every vector |
| 03.3 | Persistence: two JVM launches share the datastore; rollback after restart is rejected | `RestartRollbackTest` |
| 03.4 | Cross-build `arm64-v8a` and `x86_64` with NDK 28.2.13676358; check 16 KiB `LOAD` alignment; record `.so` sizes | `readelf` alignment check script |
| 03.5 | `docs/Update_Client_Decision.md`: selected library, version, license, supported spec features, results, ABIs, size, memory, rejected alternatives | — |
| 03.6 | The upstream suite the baseline names: [tuf-conformance](https://github.com/theupdateframework/tuf-conformance) drives the bridge through `ConformanceClient` (its CLIENT-CLI.md contract). `refreshAndFetch` takes a list of target names checked against one refresh; an empty list only refreshes. Each expected failure is listed with its cause. | `pytest tuf_conformance --entrypoint update/build/conformance/tuf-bridge-client`; strict `.xfails`; CI runs the upstream action pinned by commit |

**Acceptance.** python-tuf reference and the tough bridge give identical accept/reject results for every vector, before and after restart; Android `.so` files are 16 KiB aligned. **Device.** API 28/37 runs require an emulator or device; blocked if unavailable. **Exit.** Decision record; activation flag stays off if any vector disagrees.

### Issue 04 · Reproduce intelligence candidates (depends on 01)

**User journey.** A reviewer reads `poll.json` and `diff.json` for each daily run and promotes only gated candidates.

| Step | Change | Failing test first |
|---|---|---|
| 04.1 | `publisher/sources.json` registry and loader with schema validation | `test_source_registry_rejects_unapproved_source` |
| 04.2 | `poll.json` with changed/unchanged/failed; unchanged keeps the original revision; failure leaves no candidate | `test_unchanged_source_records_successful_poll` |
| 04.3 | `--promoted DIR` baseline (default `seed/`), `diff.json`, review gates | `test_source_rollback_and_withdrawal` (changed revision, stable revision, unreachable source, single-record withdrawal with expected counts) |
| 04.4 | `withdrawals.json` applied before candidate output, recorded in provenance | same test |
| 04.5 | Live replay of the pinned revision from `raw.githubusercontent.com`; raw and canonical digests must equal `seed/provenance.json` | `python3 publisher/build_feed.py --csv … --revision 4261561… --source-date 2026-10-20T19:19:33Z --out …` |
| 04.6 | The daily workflow writes `poll.json` through `--poll` and keeps it when the poll fails; the `seconds` budget bounds the whole download | `test_daily_workflow_keeps_every_poll_record`, `test_download_enforces_byte_and_time_budgets` |

**Acceptance.** Same source replayed twice gives identical canonical bytes; empty, malformed or sharply shrunken input cannot reach signing. **Exit.** Candidate artifacts reproducible from pinned inputs.

### Issue 05 · Production evidence store (depends on 02, 04)

| Step | Change | Failing test first |
|---|---|---|
| 05.1 | Schema v2 migrations, `EvidenceStore` (prepared statements, generation-scoped lookups by file hash) | `GenerationMigrationTest`: v1 seed → v2 generation 1 with 3,228 rows and identical canonical digest |
| 05.2 | `GenerationImporter`: stage → validate count/digest/integrity → activate in one transaction | Kill (exception or process exit) midway; previous generation and index still answer |
| 05.3 | Withdrawals, multi-source evidence, reader pinning | Alternate source survives a source-specific withdrawal; a scan started before activation sees one generation |
| 05.4 | App switches lookups from `SeedIndex` to `EvidenceStore` | `DocumentScanTest` still green |

**Acceptance.** All of the above on Android SQLite (Robolectric or emulator). Low-space handling: import refuses when free space is below a reserve and keeps the active generation.

### Issue 06 · Signed feed locally (depends on 03, 04, 05)

Steps: 06.1 `publisher/release/build_catalog.py` builds `catalog.json` + record targets and signs with python-tuf using ephemeral keys in a temp directory; 06.2 local HTTP test server; 06.3 `UpdateRepository` returning `Activated`, `AlreadyCurrent`, `Deferred` or a typed error; 06.4 `SignedUpdateRoundTripTest`: test indicator absent in A, present in B, removed in C; tampered B rejected while readers keep A; replay of B idempotent; older generation and equal-generation/different-content rejected; interrupted retry recovers. **Acceptance.** Round trip passes against the real bridge and Android SQLite. Test keys never leave the temp directory; release builds cannot reach the test root.

### Issue 07 · Daily checks and manual refresh (depends on 06)

Steps: 07.1 `UpdateScheduler` unique periodic work (24 h, network constraint, optional unmetered preference, exponential backoff with cap); 07.2 `UpdateWorker` and “Update now” through the same coordinator; 07.3 status screen with last attempt, last verified check, active generation, upstream date and next eligible window; 07.4 `UpdateWorkerConcurrencyTest` (work-testing). **Acceptance.** Manual + periodic together activate at most once; offline keeps the last dataset with its date; 72 h without verification shows a warning. **Exit (milestone).** End-to-end signed daily update demonstrated locally.

### Issue 08 · Installed apps within declared scope (depends on 02, 05)

Steps: 08.1 `InstalledArtifactSource` (visible packages of the current user; base + `splitSourceDirs`; version code and `lastUpdateTime` snapshot before/after); 08.2 scope summary (visible count, filtered/other-profile limits); 08.3 optional `inventory` flavor with `QUERY_ALL_PACKAGES`; 08.4 merged-manifest allowlist test; 08.5 (added at checkpoint 7) a notice and consent before the first check, which Play's policy for `QUERY_ALL_PACKAGES` requires. **Failing tests.** `SplitInventoryTest` (benign split-only fixture → split-specific result), package-changed-mid-scan → one retry then “changed”. **Acceptance.** No invented coverage for invisible or unreadable apps.

### Issue 09 · Trustworthy APK identity (depends on 05, 08)

Steps: 09.1 engine `SignerSet` canonical encoding (`ats-signerset-v1`, sorted unique SHA-256 of DER certificates); 09.2 standalone APK verification with Google `apksig` for platforms 28–37: every platform from the APK's own minimum up to the device's, with the signers that the device's platform uses, and bounds that apply before apksig reads the file (refined at checkpoint 8); 09.3 installed apps via `SigningInfo` (current set, rotation history, multiple signers kept separate); 09.4 generated benign APKs signed with disposable keys: good, corrupted, unsigned, rotated (v3 lineage and v3.1), two-signer, mismatched split; 09.5 (added at checkpoint 8) a picked APK is staged in app-private storage, hashed while it is copied, and its signature is verified on the same bytes. **Failing test.** `SignerIdentityTest` expects the reference decision for each. **Acceptance.** Name, old certificate or shared signer alone never yields a confirmed identity.

### Issue 10 · Detection beyond the seed (depends on 05, 09)

Steps: 10.1 engine `EvidencePolicy` decision table; 10.2 versioned declarative rules in `rules/` with eligibility, source group, scope, evidence ID, severity, explanation, expiry; allowlisted interpreter; 10.3 categories (surveillance/watchware, PUA, test marker, confirmed malware) kept distinct. **Failing test.** `EvidencePolicyTableTest` covering strong evidence, conflicting sources, exclusions, allowlist scope, withdrawals, and that a lone permission, copied name or duplicated upstream report cannot reach HIGH_CONFIDENCE. **External.** Real new malware entries need reviewed, redistributable evidence (maintainer).

Refined before 10.1. Every verdict comes from one table in `engine/.../policy/EvidencePolicy`. Its input is the subject (a file's SHA-256 and, for an APK whose signature verified, its release: package, exact current signer set and version code), the observations that matched it, the withdrawals, the user's exceptions and the time. An observation has a kind, which says how much it pins down (an exact file; a release; or, weakest, a signer, a package name, a permission or a manifest signal), a category, a source, an evidence ID, an independence group and an optional independent review. Categories (10.3) are `test-marker`, `known-good` (a vetted release, never a file, name or certificate alone), `surveillance-associated`, `pua` and `malware`. The table, applied in order:

| Step | Condition | Decision |
|---|---|---|
| 1 | An observation whose source and evidence ID are withdrawn | Dropped; another source's record for the same file stays |
| 2 | A known-good release and weaker threat evidence (signer, name, permission, manifest) | That evidence is set aside, never deleted from the decision |
| 3 | A known-good release, or the project's test marker, with threat evidence it cannot set aside; or exact-file or release evidence labelled `pua` with evidence of either kind labelled `surveillance-associated` or `malware` | **Review**, marked as a disagreement, with both sides as evidence |
| 4 | No threat evidence left | **Self-test** if the marker matched, otherwise **No known match** |
| 5 | An exact file or a release, `surveillance-associated` or `malware`, reviewed for high confidence by a reviewer outside the source's independence group, and no disagreement | **High confidence** |
| 6 | Any other threat evidence | **Review** |

A user's exception (an exact file, or a release, with an optional expiry) that covers all the remaining threat evidence marks the decision as excepted and changes nothing else: the evidence stays visible. A release exception never covers an exact-file record. "Exclusions" in the failing test are these exceptions. The table never reads a review on a signer, name, permission or manifest observation, so data cannot promote one. 10.2's rules are JSON (`rules/rules.json`, format `ats-rules-v1`, specified in `rules/README.md`) read by a strict, bounded reader in the engine: 1 MiB of UTF-8, 2,000 rules, nesting depth 6, 16 members per object, 512 characters per string, no duplicate keys, only listed fields, and no null, fraction, exponent, sign, leading zero or lone surrogate. A rule names its ID and version, which together are its evidence ID, its kind, category, plain-text explanation, source and independence group, an optional review and an optional expiry date. Each kind has fixed predicates, compared exactly: an exact file's SHA-256; a release's package, exact current signers and optional version-code range; one signer certificate; a package name; a declared permission; or one of five manifest signals. Three refinements of the plan: a rule has no severity, because the table derives every verdict and a rule must not claim one; a release lists its signers as 1 to 16 certificate digests, sorted and unique, so a reviewer can read each certificate where a set digest would hide them; and dates run from 2000 to 2099, where Java and Python agree. Eligibility follows from the kind: facts a scan did not read match nothing. An expired rule matches nothing from 00:00 UTC on its expiry date. `tools/check_rules.py` is a second reader of the format for the host and CI, and `tests/rule-vectors` holds both readers to the same summaries and the same refusal messages. No reviewed production rules exist, so the shipped rule set is empty until the maintainer admits some. Wiring rules into installed-app and picked-APK scans follows 10.3.

Done in 10.1: `DocumentScan` takes its verdict from the table. It passes the project's test marker and the active database's listing, an exact file labelled `surveillance-associated` in that source's own independence group, with no review. The only outcome that changes is the marker listed by a source, now a disagreement instead of a self-test that hid the listing. `tools/scan.py` decides that case the same way. Source, group and reviewer names are the evidence store's source IDs (`[a-z0-9][a-z0-9._-]{0,63}`), and a database whose name is not one stamps no verdict (`DATABASE_UNAVAILABLE`).

Done in 10.3: the categories stay distinct in what the app says. A report carries its decision's flags (`ScanReport` v2), in the engine and in `tools/scan.py`, and saved screen state keeps them. A review names each category of threat in its evidence, the most serious first: a source labels the file malware, which no independent review has confirmed; associates it with surveillance apps (stalkerware or watchware), which alone does not establish malicious use; or labels it potentially unwanted, which does not say it is malicious. A disagreement says so and lists both sides. Every result with evidence lists each piece on one line: its category, how much it pins down, its source and its record. A withdrawal, a set-aside or the user's exception is said in a line of its own, and an installed app's finding says the same. A high-confidence result keeps its general headline: a report does not yet say which evidence a reviewer promoted, so it cannot name the confirmed category. That needs the review and the source lineage in the report's evidence, which comes with rule evidence in scans (10.4), as do rule explanations.

Done in 10.4: rules are evidence in a picked file's scan. The build bundles `rules/rules.json` in the APK, the app reads it within the engine's bound the first time a file is checked, and `DocumentScan` gives the evidence table the rules that match the file at the time of the scan, beside the marker and the listing; `tools/scan.py` does the same with its own reader. A report names the rule set's revision (`ScanReport` v3), and its evidence carries each rule's explanation, its review and whether that review confirmed the result. The table marks as confirmed the promoted exact-file or release records behind a high-confidence decision, so high confidence and confirmed evidence always go together, and a report that says otherwise is refused. A high-confidence result names each category a reviewer confirmed, the most serious first. Under each piece of evidence the app shows the rule's explanation as written and who reviewed it, and whether that review confirmed the result. A rule set that cannot be read stops the scan with no verdict (`DATABASE_UNAVAILABLE`), because rules that were not checked are not a clean result. The engine and the host scanner decide the 20 hand-written cases in `tests/decision-vectors` to the same lines. Saved screen state keeps the new fields and still reads state saved before them. Installed apps and a picked APK's verified release are still checked against the database only: rules about them need the APK's permissions and manifest signals as facts, which is 10.5.

Done in 10.5: installed apps, and a picked APK whose signature verified, are checked against the rules as apps. A check of installed apps reads the bundled rules before any package, and a rule set that cannot be read stops it with no app checked. A package's base APK is decided as the release that Android verified when it installed the package, its name, exact current signers and version code, when Android reports verified signers for a valid package name, with the permissions the package requests and the manifest signals of every service and receiver it declares, disabled ones included, since an app can enable its own components. Each split is decided as a file, so a package's release counts once. Android returns these facts only to a caller that asks (`GET_PERMISSIONS`, `GET_SERVICES`, `GET_RECEIVERS`, `MATCH_DISABLED_COMPONENTS`), and services and receivers are asked for in calls of their own, so that no single reply carries every component of a large package. The snapshots taken before and after reading a package include them, so a change to them during the check counts as a change. Every package is decided as of the time the check started, and the result names the rule set's revision. A picked APK whose signature verified is decided again as the release it declares. Its requested permissions and declared components are not read yet; apksig's binary manifest reader, which already gives its name and version, could read them within the same bounds. The notice before the first check now names the signing certificates, permissions and declared services and receivers that a check reads, and its version rose to 2, so a user who accepted the first notice is asked again. Issue 09.3 had started reading signers without saying so in the notice.

### Issue 11 · Archives, coverage and user actions (depends on 02, 05, 10)

Steps: 11.1 engine `ArchiveReader`: bounded central-directory ZIP/APK parser (2,000 members, one nested level, 32 MiB/member, 128 MiB total, 100:1 ratio after 1 MiB, 30 s budget, STORE/DEFLATE only) with explicit events for duplicates, ambiguous names, encryption, unsupported methods, symlinks and budgets; 11.2 `TreeScanner` for SAF folders; 11.3 evidence-details screen, system App Info action, false-positive report preview. **Failing tests.** `ArchiveBudgetTest` (benign nested, duplicate, encrypted, oversize, truncated), `ReviewActionTest` (match + skipped member survive rendering and export).

Refined in 11.1. The reader trusts only the central directory, and it reports every way another reader could see something else without settling it. The file must end with exactly one end record, whose comment reaches the end of the file. The directory must be on disk 0 where that record says, end where the record begins and hold exactly the entries it declares; otherwise the archive is `NOT_READABLE` and nothing in it is listed. ZIP64 records are not read: an archive or an entry that needs them is reported as `ZIP64`. The directory is read as a stream, and one check lists at most 2,000 entries in all, nested archives' entries and directory entries included; the rest are not listed (`MEMBER_LIMIT`). Each entry's local header is compared with the directory: name, flags, method, checksum and sizes. A header that announces a data descriptor may leave the last three zero, and the descriptor must then give them. A disagreement is `HEADER_MISMATCH`. The entries, with an APK Signing Block whose two size fields and magic agree, must account for every byte before the directory exactly once. The only exception is fewer than 4,096 zero bytes that end where such a block starts, at a multiple of 4,096 bytes. apksig, the library behind `apksigner`, writes them so that the block starts on a page boundary. Bytes that no entry accounts for are `UNREFERENCED_DATA`, judged only when every entry is listed and placed, and entries that share bytes are `OVERLAPPING_DATA`. A name is `AMBIGUOUS_NAME` when readers can take it differently:
- bytes past ASCII without the UTF-8 flag, or invalid UTF-8;
- an empty, absolute or drive path, or a backslash;
- an empty, "." or ".." part;
- a control, formatting, line-separator or paragraph-separator character;
- more than 4,096 bytes, shown by its first 4,096 and an ellipsis;
- a Unicode Path field in either header that gives another name;
- a trailing slash on an entry that is not an empty directory.

Two entries whose names have the same bytes are `DUPLICATE_NAME`. Unix file types count only in attributes written by Unix or macOS. A member is read only under all of these conditions:
- it is stored or deflated;
- it is not encrypted (flags 0x1, 0x40 or 0x2000, or WinZip AES);
- it is not a link or a special file;
- it is on disk 0;
- its declared size is within 32 MiB.

It is expanded 64 KiB at a time, and each step's bytes are counted as they are produced. Past the declared size it is `DAMAGED`. Past 100 times its stored size, once 1 MiB has expanded, it is `RATIO`. Its deflate stream must end exactly where its stored bytes do. Before each member is read, its declared size is checked against what is left of the 128 MiB total; once one does not fit, no later member is read (`TOTAL_LIMIT`). A member whose bytes start as a ZIP file does is listed one level down, from a copy held in memory. One level further down, such a member is hashed as a file, and its contents are marked `TOO_DEEP`. A member read whole whose CRC-32 differs from the directory's keeps its digest, which describes the bytes read, and is marked `CRC_MISMATCH`. Cancellation, an interrupted thread, the 30-second clock and a read error stop the check, and every member not read by then carries that reason. A listing is complete only when every member was read whole and nothing about the archive or any member is ambiguous.

Done in 11.1, first part: the engine's `ArchiveReader`, as described above, with `ArchiveListing`, `ArchiveEvent` and `ArchiveSource`. `ArchiveBudgetTest` builds every archive from harmless text at test time. Its 35 tests include a pass over 6,000 randomly damaged archives, which must never throw. Names are returned as the archive gives them, flagged when ambiguous, so whatever shows one must make control and formatting characters visible. No scan used the reader until the third part.

Done in 11.1, second part: `ArchiveScan` decides each member that the reader read whole as a file, as `DocumentScan` decides a picked file: its digest against the database, and against the rules that match it at the time given. `DocumentScan.lookUp` looks up a file hashed elsewhere exactly as `read` looks up one it hashed itself. `ArchiveReport` keeps one report per member read and the reader's reason for every member not read. Its verdict is the strongest among the members decided, with threat evidence ranked above the project's test marker as for installed apps. A finding is kept whatever else was missed. "No known match" is said only when every member was decided and nothing about the archive or a member is ambiguous: a duplicate or ambiguous name, a local header that disagrees, an archive too deep to list, or bytes no entry accounts for each leave the coverage partial. No member decided means no verdict, while an archive without members is complete. A member read whole can miss its verdict only at the lookup: a database that cannot answer, or a cancelled check, after which nothing more is looked up. Every member must be checked against one generation of the data. `ArchiveScanTest` holds these rules.

Done in 11.1, third part: a picked file's scan now lists and decides the files inside it. When the scan completes with a verdict and the file starts with a ZIP local file header, `ArchiveFiles` lists it with the reader. It reads the private copy that the signature check reads (issue 09.5), after that check, so the files inside come from the bytes the digest describes. The listing keeps the reader's limits, except its time limit. That is the reader's 30 seconds or the time left before the scan's deadline, 10 seconds before its 120-second timeout, whichever is shorter. With no time left, the listing is `TIMED_OUT`. A copy that cannot be opened is `READ_ERROR`. `ArchiveScan` then decides each file read whole against the same rules, at the same time, as the file itself. One scan checks the file and every file inside against one generation of the data. `PinnedLookup` pins the store's generation at the scan's first lookup and releases it when the scan ends, so an update that lands mid-scan cannot mix two generations in one result. A result that did mix them would end as a read error with no verdict. Without room for the copy, the result says that the files inside were not checked. The result can open with a sentence about the files inside:
- a finding inside, when it is more serious than what the file's own digest found;
- unless the file itself is a threat, that the files inside were not all checked.

So "no known match" is never said alone about an archive whose contents matched or were not all checked. A section on the files inside follows:
- how many were checked, and what kept the archive's own list of files from being whole;
- up to 10 findings, the most serious first, each with its path, verdict, digest, evidence and notes;
- the files not checked, grouped by reason;
- the files that other apps may read differently, grouped by kind.

Each group shows its count and up to 5 names. Each name is data from the file. Control, formatting, surrogate, private-use, unassigned and default-ignorable characters, and separators other than the space, are shown as code points such as [U+202E]. So are the screen's own two marks, › between nested names and … where a long name is cut. No name can reorder, hide or imitate the text around it. A name longer than 100 characters as shown keeps at most its first 49 and last 50, never cutting a character or a code. Saved screen state keeps only the archive's verdict and coverage, or that there was no copy. After the process dies, the opening sentences return and the section asks to choose the file again. Saved state that no archive check could produce restarts the screen. Testing this showed the reader calling apksig's page padding `UNREFERENCED_DATA`. It now accepts that padding, as described above. Only a file that starts with a ZIP local file header is listed. A self-extracting archive, or a ZIP after other data, is hashed only as a file. `ArchiveTextTest`, `PickedFileTest`, `StoreLookupTest`, `ScanControllerTest` and `ReportTextTest` hold these rules. `DocumentScanTest` checks a picked APK's files on a device and has not run. Next: issue 11.2.

Refined in 11.2. "Scan a folder" opens the system folder picker (`ACTION_OPEN_DOCUMENT_TREE`). On Android 11 and later the picker refuses the root of internal storage, the root of each reliable SD card and the `Download` directory itself ("Access documents and other files from shared storage", Access restrictions, read 2026-12-08). The app takes no persistable access: the grant serves one scan, and saved folders are not offered. `TreeScanner` lists the chosen folder through `DocumentsContract`, the children of each folder with `buildChildDocumentsUriUsingTree`, sorted by name and then document ID so that one folder lists the same way twice. It checks each document as a picked file is checked (`PickedFile`), so a document's result never depends on how it was reached. Every document and every file inside one is checked against one generation of the data, pinned for the whole scan, and against the rules at the time the scan started. The scan has these bounds:
- **Depth.** Folders more than 16 levels below the chosen one are not listed (`TOO_DEEP`).
- **Entries.** At most 2,000 entries in all, folders included; the listing stops there (`LIMIT`).
- **Time.** Ten minutes for the whole scan. Each document's signature check and listing keep their own 30-second limits and end by the scan's deadline. The user can stop the scan at any time.
- **Names.** A provider's display name longer than 4,096 characters keeps its first and last 2,048, never cutting a character in two.

A provider may list one document in several folders (`DocumentsContract.Document.COLUMN_DOCUMENT_ID`: "that single document may be included as a child of multiple directories"). A document or folder is therefore read once, under the first path that reaches it, and a folder that is reached again, even inside itself, is not listed again. Each document that is not read keeps a reason, and none of them is a verdict:
- `VIRTUAL`: the provider marks it virtual (`FLAG_VIRTUAL_DOCUMENT`), with no bytes of its own to hash.
- `PARTIAL`: on Android 10 and later, the provider marks it incomplete (`FLAG_PARTIAL`), "likely its contents are being downloaded".
- `NOT_LOCAL`: on Android 17 and later, the provider's sync state (`COLUMN_CONTENT_SYNC_STATE_FLAGS`) says its contents are not on the phone. Such a document is never opened, so the scan does not make the provider download it. A provider that reports no sync state, as on every earlier release, may still download a document when the scan opens it.
- `TIMED_OUT` or `CANCELLED`: the scan stopped before reaching it.

A folder whose own listing is not whole keeps its reason: `TOO_DEEP`, `LIMIT`, `LOADING` when the provider says it is still loading (`EXTRA_LOADING`), `PROVIDER_ERROR` when it sends an error with the listing (`EXTRA_ERROR`), `ACCESS_DENIED` when the listing is refused, as after the grant is revoked, `READ_ERROR` when it fails otherwise, and `TIMED_OUT` or `CANCELLED` when the scan stopped first. A document read whole is checked again after its read. If its size or modification time no longer match the listing, it has changed, and its result is `CHANGED`, with no verdict. The engine's `FolderReport` combines the documents as `ArchiveReport` combines members. The verdict is the strongest finding, inside archives included. "No known match" is said only when every document and every file inside one was decided and every folder was listed whole. With nothing decided there is no verdict, while an empty folder is complete. The result names the folder, how many of the documents found were checked, up to 10 findings with their paths, digests and evidence, the documents not checked grouped by reason, and the folders not listed whole, with names shown as in 11.1. Saved screen state keeps only the verdict, coverage and counts. **Failing tests.** `FolderReportTest` (engine), `TreeScannerTest`, `DocumentTreeTest` (a fake provider under Robolectric), `FolderScanTest`, `FolderTextTest`, `FolderControllerTest` and `MainActivityFolderTest`.

Done in 11.2 on the host. `FolderScan` runs one scan for the screen. It reads the rules and pins one generation before it asks the provider anything. Without either, or with a generation of several sources, which a report cannot name, there is no scan (`DATABASE_UNAVAILABLE`) and the folder is not read. A choice that is not a `content:` folder tree is refused before anything is read. `TreeScanner` lists the folders first, level by level, and then checks the documents in the order found. At the entry limit a folder is still asked for its entries, which says whether it has any. An entry without the ID, name or type that the contract requires fails its folder's listing (`READ_ERROR`), and a folder that is gone before it is listed is not an empty folder. A refused or cancelled listing is not asked again. A provider that refuses the sync-state column is asked again without it, and a sync-state or partial flag on a release that does not define it means nothing. `CHANGED` also covers a document whose bytes read differ from its listed size, one that is gone after its read, and one whose second lookup fails. The document in progress at a stop and every later one take the stop's reason, except a document the provider flagged, which keeps its flag's reason. A listing or lookup that fails after a stop takes the stop's reason too. The folder's URI serves one scan and is never saved, and saved state holds no name.

Testing showed that a stop cannot end a provider's opening of a document. Android opens a document for reading as a typed open, and `DocumentsProvider` serves that open without the caller's signal (read with `javap` from the API 37 framework classes). A stop cancels the listing or lookup in progress and closes a document's stream once it is open. An open that a provider holds, for example while it downloads, still ends only when the provider answers, and until then the screen says "Stopping the scan…". Opening through `ContentProviderClient.openFile`, which passes the signal on to `openDocument` and still checks the URI grant, with a bounded wait after a stop, is a follow-up for issue 13, where it can be tested on the S26. `FolderReportTest`, `TreeScannerTest`, `DocumentTreeTest`, `FolderScanTest`, `FolderControllerTest`, `FolderTextTest` and `MainActivityFolderTest` hold these rules. None has run on a device. Next: issue 11.3.

Refined in 11.3. Each result on the main screen gets a details button while its result is in memory. That holds for a picked file with a verdict, for a folder scan that finished since the app last started and for a check of installed apps that checked at least one app. The button opens the details screen, `DetailsActivity`, which is not exported. Just before opening it, the main screen hands it that one result through the app's memory (`ThreatScannerApp.details`). The details screen releases it when it closes. Nothing about it is written to saved state, an intent or a file. Once Android has ended the app, the details screen says that the details were not kept and offers nothing. A picked file's own result is in saved state already (issue 02), so its details show it, and say, as the main screen does, that the files inside were not kept.

The details screen shows the result as the main screen does, but lists every finding, and every name in each group. The main screen stops at 10 findings and 5 names per group. Names are shown as in 11.1. Under the result, review guidance says:
- the app only reads, and never deletes, moves or changes a file or an app, so what to do is the user's decision;
- for a finding, to review its evidence and source before acting; a result that needs review is not a confirmed finding;
- for installed apps, that App Info shows an app's permissions and lets the user uninstall it;
- for a finding that needs review or is high-confidence, that a report can be previewed, and shared only if the user chooses.

**App Info.** For a check of installed apps, "Open App Info" lists the apps that the result names: those with findings, then those not checked whole. The app the user picks opens in Android's own App Info screen (`Settings.ACTION_APPLICATION_DETAILS_SETTINGS` with a `package:` URI). The scanner starts that screen and does nothing else there. Removal and permission changes are the user's own decisions, made in Settings. Starting another app's activity needs no package visibility (`<queries>`). On a phone without that screen, the user gets a message and the app does not crash (`ActivityNotFoundException`).

**False-positive report.** A result can hold findings that need review or are high-confidence. For those, "Report a false positive" lists the findings and opens a preview for the one the user picks (`ReportActivity`, not exported). The project's self-test marker is not offered. The preview shows the exact text that would be shared:
- the scanner's version;
- the result, and what was checked: a picked file, a file inside one, a file in a chosen folder, a file inside one of those, or an installed app's APK with the app's version code;
- the finding's SHA-256 and size;
- each piece of evidence as the screen shows it, with its source and record, and the decision's notes;
- the generation, source, revision and date of the data, and the rules' revision;
- how much of the scan that found it was checked, for an archive, a folder or an app's APKs, as counts by reason.

Names are off by default. A switch adds the finding's own path, or the app's package and APK names, shown as on screen. A report never includes other files' names, other folders' names or other apps. A file that was skipped is only counted under its reason. The engine keeps no archive offsets, so a file inside is identified by its digest. "Share" opens Android's share sheet (`Intent.createChooser` around `ACTION_SEND` with `text/plain`) and passes only `EXTRA_TEXT`, the text shown. The app sends nothing itself and has no reporting address. Where reports go is a maintainer decision (section 10). The preview is rebuilt from memory. Its intent holds only the finding's place in the list, and its saved state holds only the switch. Both new screens fall under open item 1 of `docs/Security_and_Compliance.md`, recents and screenshots, as the main screen does.

**Failing tests.**
- `DetailsTextTest`: lists past the main screen's limits, and the guidance for each kind of result.
- `FalsePositiveReportTest`: the fields for each kind of finding, with names off and on, shown visibly.
- `ReviewActionTest`: a finding inside a picked archive and a file inside it that was skipped survive rendering and export. The details list both. The report has the finding's digest and evidence and counts the skipped file under its reason. It names neither file unless names are on, and then only the finding. The share carries exactly the text shown.
- `DetailsActivityTest`: the actions offered, the App Info intent, and a phone without App Info.
- `ReportActivityTest`: the preview, the switch and the share.
- `MainActivityDetailsTest`: when each details button shows, what it opens, and what the details screen says once the app has restarted.

### Issue 12 · Measure accuracy (depends on 07, 10, 11)

Steps: 12.1 `evaluate.py` cohorts, categories, known/unseen slices, cluster bootstrap by independence group; 12.2 leakage audit (holdout hashes vs frozen feed and dev cohort); 12.3 `evaluation/dataset-card.md`, minimized results schema; 12.4 `EvaluationContractTest`. **Acceptance.** Tooling reconstructs denominators and intervals. **External.** A real blinded evaluation needs an independent licensed corpus; until then no accuracy figure is claimed and release status stays beta.

Refined in 12. Everything here runs on the host, on synthetic rows. No sample is fetched, opened or run, and no accuracy figure is claimed. A real evaluation needs an independent, licensed corpus and a partner, which are external (section 10, item 7).

**12.1 Rows, cohorts, categories and intervals.** `tools/evaluate.py` keeps `evaluate(rows)` as it is: strict rows of known truth, with the same metrics and Wilson intervals. A new `report(...)` builds the full report around it, and the command prints that report. A row is one independent unit or one cluster representative. The CSV keeps the three required columns and the optional `coverage`, and adds optional columns, in any order:
- `cohort`: `dev` or `test` (default `test`). Metrics are given for each cohort, and gates use `test` only.
- `category`: the truth category of a malicious unit, `malware`, `surveillance` or `pua`, kept apart as `docs/Detection_and_Accuracy.md` requires. Sensitivity and coverage are also given for each category.
- `finding_category`: the category the scanner reported for a `high` or `review` decision. Review counts on completed benign units are also given for each category.
- `cluster`: the independence group or family, by default the unit itself. It drives the cluster bootstrap.
- `sha256`: the unit's digest, for deduplication and the leakage audit.
- `first_seen`: the date the unit was first seen, for the chronological holdout.
- `exclusion`: `conflict`, `inaccessible`, `test-marker` or `out-of-scope`. An excluded row is counted under its reason and cohort and kept out of every metric.

Truth may also be `unknown`. Such a row is counted and kept out of every metric, as `docs/Detection_and_Accuracy.md` requires. Every other combination that `evaluate` refuses is still refused.

For every rate, the report gives the Wilson interval and a percentile interval from a cluster bootstrap: clusters are drawn with replacement, by default 2,000 times, from a seeded generator that the report records. A replicate whose denominator is empty is counted and left out. For a gate stated as a bound, the more conservative of the two bounds applies. The report gives the test cohort's prevalence, and the precision expected from its sensitivity and false-alert rate at deployment prevalences of 0.1% and 1%, or at those given.

**12.2 Leakage audit.** Before any metric, the audit refuses:
- a digest given twice: identical binaries must be one row;
- a cluster with rows in both cohorts;
- with a cutoff, a row without `first_seen`, a `dev` row after the cutoff or a `test` row on or before it.

With the frozen feed's digest lists (`--feed`, one SHA-256 per line, as in `seed/echap.sha256`), every row needs a digest. The audit records how many test units of each truth the feed already holds. It splits the test cohort into the slices `known` (its digest is in the feed), `unseen-hash` (not in the feed, but another unit of its cluster is) and `unseen-family` (neither), and gives the metrics for each.

**12.3 Freeze, dataset card and results.** `--freeze` reads a manifest: the claim tested, the commit, the APK's SHA-256, the rules' revision, the data's generation and source revisions, the cutoff and when they were frozen. The cutoff comes from it. `evaluation/dataset-card.md` is a template for the population, sources and licenses, labelling and adjudication, cohorts and cutoff, deduplication and clusters, exclusions and limitations. `evaluation/results-schema.json` describes the report. The tool checks its own report against the schema before printing it, and every object in the schema closes its keys. The report holds counts, denominators, intervals, settings, the gates, the freeze manifest and the SHA-256 of each input file. It holds no unit ID, digest, cluster, file name or package. Run twice on the same inputs and seed, it is identical, so a reviewer can rebuild every denominator and interval.

**Gates.** On the test cohort, as declared in `docs/Detection_and_Accuracy.md`:
- precision of high alerts: lower bound at least 99%;
- false alerts: the larger upper bound of the two false-positive rates at most 0.1%, with at least 4,000 completed benign units;
- sensitivity: lower bound at least 80% on at least 500 malicious units;
- coverage: at least 98% for each truth class;
- review burden: at most 2% of completed benign units.

A gate without a denominator has not passed. The report says whether every gate passed. That also needs a freeze manifest, the feed and a checked cutoff. Otherwise the status stays beta, and the report lists what failed.

**Failing tests.** `tests/test_evaluation.py`, `EvaluationContractTest`: the leakage audit; incomplete and unreadable units in each denominator; undefined metrics as null; a high alert with partial coverage; a corpus too small to support release; unknown truth and exclusions counted and kept out; categories and slices; bootstrap intervals that widen when clusters are correlated, identical across runs; the schema check, and no unit identifier in the report; bounded inputs.

### Issue 13 · Device and distribution validation (depends on 07–11)

Steps: instrumentation suites from 02–11, performance harness (1/32/256 MiB, five warm and five cold runs, P50/P95, PSS, cancellation latency), accessibility checks, merged-manifest checks per channel. **Targets.** Emulators API 28, 30, 33, 37 and the stock S26 Ultra. **Blocked here.** No KVM (emulator only under slow TCG, no performance claims), no device connection.

Refined in 13. Most of issue 13 needs a phone, or an emulator with KVM, which this container lacks. Those runs stay blocked and are listed in `docs/Status.md`. What can be built and checked here comes first, test first. No timing, memory, battery or screen-reader result is claimed from the host. The merged-manifest checks for each channel exist since issue 08 and run in both channels.

**13.1 A stop reaches the provider (from 11.2).** `DocumentReader`, which the picked-file scan and the folder scan share, opens a document with `ContentResolver.openFileDescriptor`. Android serves that read as a typed open of `*/*`, which `ContentProvider` and `DocumentsProvider` answer by calling `openFile` without the caller's signal, so a stop cannot end an open in progress (AOSP `main`: `ContentResolver.openAssetFileDescriptor`, `ContentProvider.openTypedAssetFile` and `DocumentsProvider.openTypedAssetFileImpl`; `ContentProviderClient.openFile` and `ContentProvider.Transport.openFile` for the path below). The reader will open through `acquireUnstableContentProviderClient(uri)` and `ContentProviderClient.openFile(uri, "r", signal)`, which passes the signal on and still enforces the grant, and will keep the client until the stream closes. The open runs on its own thread. The reader waits for it, and after a stop at most 2 seconds more; then it gives the open up as stopped, and a descriptor that arrives later is closed at once. Every URI the app reads comes from the system pickers, whose documents providers implement `openFile`. Failing tests first, on the JVM with providers registered under Robolectric: the provider receives the signal and a stop cancels it; a provider that ignores the signal still lets the read end within the bound; a late descriptor is closed; a refused open keeps its reason; and results are otherwise unchanged.

**13.2 Accessibility checks.** Google's Accessibility Test Framework, as a test-only dependency, checks every screen: the main screen in its states, the details screen and the report screen, in light and dark themes and at 200% font scale. It covers touch target size, labels, text contrast, duplicate clickable areas and traversal order. Each finding is fixed, or recorded with its reason. The framework is first confirmed to run under Robolectric; if it cannot, the checks run only in the instrumented suite. TalkBack, rotation and split-screen remain device steps. As built: the framework (4.1.1) runs under Robolectric with its native graphics, which the contrast checks need: they measure a capture of the window that those graphics draw, placed where the window is on the screen. The checks skip a view that is not on the screen, so each test screen is tall enough to show the page whole, and a page taller than its window fails. Every check in the framework's latest set runs, and any error or warning fails. Eight states are checked: the main screen as it opens, with a result and with every element shown; the notice before installed apps are checked; the details screen for a folder and for installed apps; the choice of app for App Info; and the report screen. Each is checked in six looks: light and dark at 100% and 200% text on a screen 360 dp wide, and light and dark on one 900 dp wide. Eight more tests check the checks, each with one known problem, or none. The one finding: the four status lines are selectable, so each is a long-press target, and some could be shorter than 48 dp. Each now has a 48 dp minimum height.

**13.3 Performance harness.** `ScanPerformanceTest`, an instrumented test, scans repeatable, harmless generated data of 1, 32 and 256 MiB: five cold and five warm runs for each size, from the app's own storage and, reported separately, through the debug fixture provider. A cold run is the first scan of a size in a newly started process. Without root the page cache cannot be dropped, and the record says so. It records wall time, throughput with P50 and P95, peak extra PSS sampled during the scan and the time from a stop to the scan's end. It also records the device model, SDK, thermal status and battery level, the app's commit and the data's generation. The S26 budgets of `docs/Android_and_Release.md` (at least 20 MiB/s P50 at 256 MiB, under 64 MiB extra PSS, under 1 second to acknowledge a stop) are asserted only when a run asks for them (`-e budgets s26`). An emulator run records numbers and claims nothing. The statistics and the data generator are plain Kotlin shared with the JVM tests, which check them first. As built: no run is cold in the page cache's sense, because an app cannot drop the page cache on a stock device: Android's API offers no `posix_fadvise` or `O_DIRECT`, and `drop_caches` needs root. The harness makes one first scan, which also opens the evidence database and reads the rules and is the first in its process when the harness runs alone, as `tools/device_check.py` runs it; then five warm runs of each size from each source; then five stops of 256 MiB from each source. Each run records the share of its file in the page cache as it starts, by `mincore` over a mapping of the file that is never read. A first scan of each size five times would need a new process for each, which `tools/device_check.py` does not yet start. The local source is the file's own descriptor, which the debug fixture provider hands over as a provider of local files does; the pipe source streams the same file through a reliable pipe, as a provider that fetches or converts its documents does, and is reported apart. The test first checks that each source is what it says: the local descriptor has the file's size and the pipe has none. Each scan goes through the app's own reader, lookup, rules and staging with the screen's deadline, on a thread of its own, and is timed there. PSS is sampled every 50 ms and once at the end, and the baseline is taken after a garbage collection. A run that is not a complete scan of the data, with its digest, every byte, no known match and no APK or archive check, or that passes the screen's 120-second timeout, measures nothing and fails the test whatever the budgets. A stop comes 20 ms after the scan opens its data, through the scan's job as the screen's stop does, and is timed until the reader returns, rounded up to the millisecond. With `-e budgets s26`, the throughput budget applies to the P50 of the local warm runs at 256 MiB, the memory budget to every run, the first included, and the stop budget to every stop. The statuses also hold the page size, the charging state, the thermal status and battery level again at the end, the app's version and, for the first scan, the database's source, revision, generation and count and the rules' revision. The commit is in the record of `tools/device_check.py`, beside the APK digests. The data needs 289 MiB, and 768 MiB more must stay free; short of that, a run with budgets fails and one without is skipped. On the JVM, the data's digests are checked against a separate implementation, the statistics against worked values, the harness against a fake target whose clock, memory and page cache each test controls, and, under Robolectric, the harness through the app's own reader over data the fixture provider serves, from the local source only, because Robolectric stands a temporary file in for a pipe. The instrumented test compiles for both channels; it has not run on a device.

**13.4 Suites only a device can run.** Instrumented tests, each also run on the JVM where it can be:
- The details and report screens over a result held in memory, a synthetic finding that needs review included, with no rule. This replaces the debug-only rule proposed in 11.3: a rule set that only debug builds read would be a second rule path, which a release must never take.
- The folder scan through a debug-only documents provider, with no system picker: a subfolder, an archive, a slow open and a stop.

**13.5 One command for a device run.** `tools/device_check.py`, on the host, with ADB. It records only the device fields listed in `docs/Android_and_Release.md`: model, SDK, ABI, verified boot state and page size. It installs the commit's debug and test APKs with `install -r`, runs the instrumented suites and the harness with `am instrument -r`, and writes a JSON record with the APK digests and each test's outcome. It never uninstalls, clears data or changes a setting, and it refuses a device below SDK 28. Its tests run against a fake `adb`. As built: `--plan` prints the commands and asks the device nothing, and `--fields-only` reads the five fields and installs nothing. A full run reads the fields, installs both APKs, and then runs the suites without the harness and the harness alone, each with its own `am instrument -r -w`. `--suite` picks one of the two, and `--budgets s26` asks the harness for the budgets. The tool stops before installing anything unless exactly one device is ready, every field is well formed and both APKs are built. A failed install stops the run and names uninstalling as the owner's decision. The record (`ats-device-run-v1`) holds the five fields, the commit and whether tracked files had changed, each APK's path, SHA-256 and size, and each test's outcome, stack and the statuses it sent. It holds no serial number. Every value, test and status read from the device is bounded, and control characters are shown as code points.

**13.6 Emulators in CI.** A job in `.github/workflows/android.yml` runs the instrumented suites on API 28, 30, 33 and 37 emulators with KVM, with each action pinned by commit. It cannot be observed from here, because `api.github.com` is blocked, so its first result is the maintainer's to read.

**Failing tests.** `DocumentOpenTest` (13.1), the accessibility tests (13.2), `PerformanceStatsTest` and `BenignDataTest` (13.3), and `tests/test_device_check.py` (13.5), each run against stubs first.

### Issue 14 · Open-source release preparation (depends on 12, 13)

Steps: Gradle dependency verification metadata, dependency lock, SBOM, two isolated unsigned builds compared byte-for-byte, signing with a disposable test key and `apksigner verify --verbose --print-certs`, privacy/security/incident documents as templates, retraction drill using the local signed feed. **Maintainer decisions.** Repository, signing identity, TUF production roles, update host, distribution channels, developer verification, contacts.

## 9. Technical assumptions (to verify during execution)

1. AGP resolves `compileSdk = 37` to the installed `platforms/android-37.0`.
2. AGP 9.3.3 is a drop-in patch for 9.3.0 with Gradle 9.5.0.
3. `tough` 0.24.0 with `aws-lc-rs` cross-compiles for Android with NDK 28.2 and runs in a JVM through JNI on the host.
4. Android SQLite transactions give atomic activation; Robolectric's native SQLite mode is representative enough for host tests, with emulator runs as confirmation.
5. The TCG emulator can boot API 37 within the session, slowly. Functional results only.
6. `raw.githubusercontent.com` serves the pinned `samples.csv` byte-identical to the handoff's raw digest.

## 10. Maintainer decisions (not taken by this execution)

1. Public repository name, hosting account and permission to run workflows.
2. Android release signing identity and custody.
3. Production TUF roles: root key holders and threshold, targets/snapshot/timestamp signers, signing service, metadata lifetimes.
4. Production update host and its HTTPS base URL.
5. Distribution channels (Play with `QUERY_ALL_PACKAGES` declaration, F-Droid, GitHub releases) and Android developer verification registration.
6. Admission of any additional data source beyond Échap.
7. Evaluation partner and corpus license.
8. Privacy policy, security contact, incident owner, corrections endpoint.
9. AGP minor-version upgrades beyond 9.3.x.
10. Owner-device testing on the S26 Ultra (ADB attachment, installation, cleanup).

## 11. Release operations and rollback

Rollback of a local change is a revert commit on `work/execution`. Data rollback is a higher signed generation with withdrawals; downgrade protection stays intact. A test rollback consists of cancelling a scan or refresh, revoking a chosen folder grant, deleting only test staging, or publishing a corrective generation. Production key incidents follow `docs/Daily_Updates.md` incident drill and need a second maintainer.
