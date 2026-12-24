# Update client decision (issue 03)

**Decision.** The app's update trust implementation is [tough](https://github.com/awslabs/tough) 0.24.0, behind the one-call JNI bridge in `native/tuf-bridge`. **Online activation stays off.** Issue 06 packages the bridge for arm64-v8a and x86_64 and adds the update client in `app/src/main/java/com/zfkirke0109/threatscanner/updates/`. A signed round trip exercises the client on the host, from HTTPS through the bridge into Android SQLite. Since issue 07, a build that names an update server checks it once a day and when the user asks. No build names one yet: the production root and repository URL are maintainer decisions. Activation also needs a whole signed update on a phone, which has not run (see [Open items](#open-items)).

Branch `work/execution`. Every number below was produced on this branch; the commit is given where it matters. Anything not measured is marked *not evaluated*.

| | |
|---|---|
| Library | `tough = "=0.24.0"`, default features off (no `http`), MIT OR Apache-2.0 |
| Binding | `jni = "=0.22.4"` (MIT OR Apache-2.0), Rust 1.97.0, edition 2024, `cdylib` `libtuf_bridge.so` |
| Java API | `TufBridge.refreshAndFetch(shippedRoot, datastoreDir, metadataBaseUrl, targetsBaseUrl, String[] targetNames, maxTargetBytes, Fetcher)` → `byte[][]` |
| Reference vectors | 13 vectors, 16 steps (6 accept, 10 reject): the bridge matches python-tuf 7.0.1 on all 16, including after a restart in a new JVM |
| Upstream suite | [tuf-conformance](https://github.com/theupdateframework/tuf-conformance) at `bb7eb05`: 119 tests, 90 pass, 29 expected failures, each explained below |
| Android | Built by `:app:tufBridgeAndroid` (issue 06). At 9539368: arm64-v8a 2,756,168 bytes, x86_64 3,256,744 bytes; 16 KiB-aligned; the same bytes from another checkout path; packaged uncompressed, adding 6,029,417 bytes to the debug APK. At 7087049: 2,756,168 and 3,256,680 bytes |
| Advisories | On 2026-12-05 `cargo-audit` 0.23.0 found none for the 143 crates in `Cargo.lock`. The next day three were published for `serde_json`, and the update to 1.0.157 removed them. `tools/osv_scan.py` asks again since issue 14.7 |

## Evidence

### Reference vectors (03.1–03.3)

`publisher/release/tuf_vectors.py` generates a disposable repository with deterministic Ed25519 test keys and fixed dates. python-tuf's `ngclient.Updater` is the reference (`tests/test_tuf_vectors.py`, run in CI from the hash-locked `publisher/release/requirements.txt`). The bridge runs the same steps in `update/src/test` (`./gradlew :update:test`).

| Vector | Steps | python-tuf and bridge |
|---|---|---|
| `valid` | 1 | accept |
| `update_after_restart` | 2 | accept, accept (every role moves to version 2 after a restart) |
| `targets_wrong_role` | 1 | reject: targets signed by the snapshot key |
| `timestamp_expired` | 1 | reject |
| `timestamp_rollback` | 2 | accept, then reject version 1 after trusting version 2 |
| `snapshot_targets_mix_and_match` | 1 | reject: snapshot lists targets 2, file holds targets 1 |
| `root_rotation` | 1 | accept: root 1 → 2 → 3, each signed by old and new keys |
| `root_rotation_old_threshold` | 1 | reject: root 2 signed only by its own new key |
| `root_rotation_new_threshold` | 1 | reject: root 2 signed only by the old key |
| `root_rotation_withheld_after_restart` | 2 | accept, then reject: after a restart the repository withholds `2.root.json` and signs a newer timestamp with the replaced key |
| `target_unlisted` | 1 | reject (`not_listed`) |
| `target_length_mismatch` | 1 | reject: one byte longer than listed |
| `target_hash_mismatch` | 1 | reject: listed length, different bytes |

Every bridge rejection reports `rejected`, apart from `not_listed` for the unlisted target. `RestartRollbackTest` runs the three restart vectors with one JVM per step, sharing only the datastore directory. The host library was rebuilt at `opt-level = "z"` (f0f71ce) and with the list API (744cfb1), and all of these still pass.

### Upstream conformance suite (03.6)

`ConformanceClient` implements the suite's [client CLI](https://github.com/theupdateframework/tuf-conformance/blob/main/CLIENT-CLI.md) on `TufBridge`, so the suite drives the same JNI path the app will use. The bridge datastore lives in `METADATA_DIR/.bridge`, and its role files are mirrored for the suite after every call. The fetcher maps the bridge's fixed https URLs onto the suite's local server. The suite can give several calls of one test the same time, so a refresh can begin at a time before the last one did, which the bridge refuses ("Clock rollback" below). Since 2026-12-23 the client therefore waits until its clock has passed the time that the bridge stored, if that is less than 30 seconds ahead. Without the wait, 2 of 30 repeated runs of the suite's static repositories failed; with it, none of 100 did.

```
./gradlew :update:conformanceClient
pytest <suite>/tuf_conformance --entrypoint update/build/conformance/tuf-bridge-client
```

Run locally at 744cfb1 with suite commit `bb7eb058854f3086f9ea06e0c80a716147641093` (2026-11-30), its pinned Python dependencies (tuf 7.0.1, securesystemslib 1.6.0, pytest 9.2.0) on Python 3.13.18, faketime 0.9.10 and OpenJDK 21.0.13.1: **119 tests, 90 passed, 29 xfailed, 23.5 s**. CI runs the upstream action at the same commit. `update/conformance/tuf-bridge-client.xfails` lists the 29 exact test names. The suite treats them as strict, so a listed test that starts passing fails the run.

| File | Passed | Expected failures |
|---|---|---|
| `test_basic.py` | 22 | 2 |
| `test_expiration.py` | 6 | 0 |
| `test_file_download.py` | 6 | 3 |
| `test_keys.py` | 8 | 6 |
| `test_quoting_issues.py` | 4 | 0 |
| `test_repository_simulator.py` | 3 | 0 |
| `test_rollback.py` | 9 | 0 |
| `test_static_repositories.py` | 1 | 1 |
| `test_updater_delegation_graphs.py` | 6 | 17 |
| `test_updater_key_rotations.py` | 25 | 0 |

The expected failures, by cause. Each cause was read in tough's source (`~/.cargo/registry/src/*/tough-0.24.0`):

| Tests | Cause in tough 0.24.0 | Consequence for this app |
|---|---|---|
| 6 `test_*keytype_and_scheme` (rsassa-pss-sha384/512, ecdsa-sha2-nistp384, ml-dsa-44/65/87) | Key types and schemes it cannot parse; a root that lists such a key fails to parse as a whole | Roles use Ed25519. A new key type, post-quantum included, needs a client release that parses it before any root lists it. |
| `test_download_with_hash_algorithms[hashes1]` | Every target must carry `sha256`; targets metadata without it fails to parse | The publisher lists sha256 for every target |
| `test_client_downloads_expected_file_in_sub_dir`, `test_static_repository[tuf-on-ci-0.11]` | With consistent snapshots it requests `HASH.dir/file` instead of `dir/HASH.file` (`cache.rs`, `target_digest_and_filename`) | Target names stay flat (no `/`). A nested name fails closed (`rejected`). |
| 7 `test_graph_traversal`, 9 `test_targetfile_search` | Loads every delegated role during the refresh. `Targets::validate` rejects the whole repository when any delegated role lists a target outside its delegated paths ("Invalid file permissions"). | No delegations in v1. With delegations, one delegate's mistake would stop every client's refresh. |
| `test_delegation_not_in_snapshot` | Downloads snapshot and targets again when the timestamp is unchanged. The target is still refused and the delegated role never trusted; only the request log differs. | Every refresh downloads snapshot and targets, so keep them small |
| `test_timestamp_content_changes` | Accepts and keeps a correctly signed timestamp whose version equals the trusted one but whose content differs. python-tuf keeps the trusted timestamp. | The publisher never re-signs a timestamp version with different content. If a bad timestamp is published, recover by publishing a snapshot version above the one it names. |
| `test_metadata_bytes_match` | Stores metadata re-serialized (`serde_json::to_vec`), not as served | None: signatures are checked over canonical JSON |
| `test_artifact_cache` | This client does not cache targets; the specification does not require it | Each update downloads the catalog again |

In 28 of the 29 cases tough refuses something, lacks an optional feature, or makes different requests. `test_timestamp_content_changes` is the exception: tough keeps validly signed metadata that the suite expects it to ignore. Exploiting it needs the timestamp key.

### Specification features exercised

| Feature | Evidence |
|---|---|
| Signature thresholds and role keys | `targets_wrong_role`, root threshold vectors, `test_keys.py` (thresholds, duplicate keys and key IDs, invalid signatures) |
| Sequential root rotation, old and new thresholds | Rotation vectors, `test_updater_key_rotations.py` (25 passed) |
| Freshness | `timestamp_expired`, `test_expiration.py` (6 passed); `test_faketime` passed, so the suite's time shifting reaches the JVM and the library |
| Rollback, including after restart | `timestamp_rollback`, `test_rollback.py` (9 passed), `RestartRollbackTest` |
| Snapshot/targets consistency | `snapshot_targets_mix_and_match` |
| Target length and hash | Length and hash mismatch vectors |
| Consistent snapshots | All vectors; suite default. Flat names only (above). |
| Delegations | 6 of 23 delegation tests pass: basic, single-level, two-level, a cyclic graph, two roles delegating to a third with different paths, and a cached role checked against its current delegator. The other 17 are the loading and validation differences above. Not used in v1. |
| Persistent trusted metadata | Datastore under the app's directory; persisted-root anchor (below) |
| Clock rollback | tough refuses a refresh when the clock reads earlier than its stored `latest_known_time.json`. The bridge decides which time stands there (below). |

## What the bridge adds to tough

These are integration requirements found while testing; each has a test.

1. **Persisted-root anchor.** tough always starts verification from the root it is given. It persists newer roots, but does not use them on its own. Without the bridge's `anchor()`, step 2 of `root_rotation_withheld_after_restart` was accepted (checked during 03.3 by deleting the persisted `root.json`). The bridge starts from the persisted root when its version is newer than the shipped one (`anchor_prefers_a_newer_persisted_root`, `RestartRollbackTest`).
2. **Canonical target names.** `TargetName::new("../catalog.json")` resolves to `catalog.json`. The bridge refuses any name whose resolved form differs, or that starts with `/`, before any download (`badArgumentsFailBeforeAnyDownload`).
3. **Failure kinds.** tough reports a target longer than its listing as a transport error. The bridge reports `transport` only when the app's fetcher threw or returned more than its cap; verification failures are `rejected` (`rejectedStepsFailVerificationNotTheHarness`).
4. **Bounds.** Metadata limits of root 256 KiB, timestamp 64 KiB, snapshot 1 MiB, targets 4 MiB and 32 root updates. The caller's per-target cap is checked against the trusted listing before any target is downloaded (`aTargetOverTheCallersCapIsNotDownloaded`). A fetcher reply over its cap fails (`anOversizedResponseIsRefused`).
5. **Network stays in the app.** tough's `http` feature is off, and every download goes through the Java `Fetcher`, so host policy, redirects, timeouts and caps are the app's. Base URLs must be https.
6. **One trusted state for several targets.** One call refreshes once and returns each requested target, and an empty list only refreshes (`severalTargetsShareOneRefresh`, `anEmptyTargetListOnlyRefreshes`). Issue 06 reads a catalog and its record files this way.
7. **Only a refresh that verified sets the time** (2026-12-24). tough stores the time at the start of every refresh, before it has verified anything (`Datastore::system_time`), and refuses an earlier clock from then on. So one refresh while the clock ran ahead, even one that failed, stopped all later ones until the real time had caught up. The bridge keeps the time of the last refresh whose metadata verified in a file of its own, `verified_time`, and puts tough's file back to it before each refresh.
   - A refresh that found no server, was cut off or was refused leaves no time that counts (`aTimeThatNoRefreshVerifiedDoesNotCount`, `onlyMetadataThatVerifiedMoveTheVerifiedTime`).
   - Metadata verify only until they expire. So a clock that ran ahead can hold later refreshes back until that expiry at most, which for this project's feed is 48 hours after the timestamp was signed (`LIFETIMES` in `publisher/release/sign_feed.py`).
   - The price: a clock that is set back is refused when it reads earlier than the last refresh that verified, and no longer when it reads earlier than the last one tried. The checks against older versions never used the time.
   - If the file cannot be read or written, the refresh fails as `internal` (`aVerifiedTimeThatCannotBeReadFailsTheRefresh`, `aVerifiedTimeThatCannotBeKeptFailsTheRefresh`).

## Android builds (03.4)

Built with NDK 28.2.13676358 for API 28 (the app's minSdk). Results at 744cfb1:

| ABI | Bytes | gzip -9 | sha256 | LOAD alignment | NEEDED | SONAME |
|---|---|---|---|---|---|---|
| arm64-v8a | 2,762,952 | 1,348,164 | `86538a27e0147f61d1bd366a6a32ada81d424ee62936fbc353171bb7bc7acee5` | 4 × 0x4000 | libdl.so, libc.so | libtuf_bridge.so |
| x86_64 | 3,270,440 | 1,477,658 | `cb5cba21498b1d17cae1dc1ffa894c31edf3886d304d933cf943793c2d231a38` | 4 × 0x4000 | libdl.so, libc.so | libtuf_bridge.so |

- **Alignment.** `tools/check_elf_alignment.py` reads the program headers directly, and `llvm-readelf -lW` agrees with it.
- **SONAME.** `build.rs` sets it; rustc leaves it unset for a `cdylib`.
- **Reproducibility.** A second arm64 build in a separate target directory produced the same sha256, and so did the two at f0f71ce.
- **Size.** The release profile uses `opt-level = "z"`. At opt-level 3 the 03.4 source built to 4,485,792 bytes for arm64 and 5,122,576 for x86_64. A day's work is a few signature checks and one hash, so the smaller library wins.
- **Linked code.** Most of the size is aws-lc, which tough links unconditionally through `aws-lc-rs` and `rustls`, even without its `http` feature. `ring` is not linked.
- **APK impact**: see [Packaging](#packaging-issue-06). An App Bundle could give each phone only its own library. Nothing here has tried one (`docs/Release_Checklist.md`).
- **32-bit ABIs** (armeabi-v7a, x86): *not built*. Android refuses to install an APK whose native libraries fit none of the phone's ABIs (`derivePackageAbi`, read in Android 9's and Android 17's source on 2026-12-24), so the app needs a phone with a 64-bit ABI. An APK built with `-PtufBridge=off` holds no native library and has no update path. Whether to support 32-bit phones is the maintainer's decision (`docs/Release_Checklist.md`).

The cross-build commands are in `docs/Status.md` under checkpoint 3.

## Packaging (issue 06)

`:app:tufBridgeAndroid` builds both ABIs with NDK 28.2.13676358 for API 28, then runs `tools/check_elf_alignment.py`. The build fails unless every LOAD segment suits 16 KiB pages. Every variant packages the libraries unchanged and uncompressed: `keepDebugSymbols` stops AGP stripping them a second time. CI checks the APK with `zipalign -c -P 16`. `-PtufBridge=off` builds without the libraries, and that APK has no update path.

The 03.4 libraries embedded 174 absolute paths from the cargo registry (`/root/.cargo/registry/src/…`), so a build on another machine could not match them. The task now replaces paths at build time:
- rustc gets `--remap-path-prefix` for the cargo home and the crate directory;
- the C compiler, which builds aws-lc, gets `-ffile-prefix-map` for the cargo home.

At 9539368:

| ABI | Bytes | sha256 | LOAD alignment | Absolute paths |
|---|---|---|---|---|
| arm64-v8a | 2,756,168 | `3913a3b011f9c8c3f37ceb5b49dbb7bcbf7d9b9d524e7cf5c5fddb1f145af1f2` | 4 × 0x4000 | 0 |
| x86_64 | 3,256,744 | `fe79a81db2b5ba284a81bfc0df34b314c7bd2ce27a29e0429a13f4972fec9c28` | 4 × 0x4000 | 0 |

A rebuild with the same flags from another directory, with a new target directory, gave the same two hashes. A different cargo home was not tried.

Two clean debug builds with the libraries gave the same APK, 13,917,756 bytes. A clean build with `-PtufBridge=off` is 7,888,339 bytes. The libraries therefore add 6,029,417 bytes, 16,505 bytes more than their combined size.

`TufBridgeOnDeviceTest` loads the packaged library on a device, reads an empty datastore and checks that a plain-http repository fails as `invalid_argument`. On 2026-12-23 it passed on Android 9 (API 28) and Android 17 (API 37) emulators, with the x86_64 library.

## The app's client (issue 06)

`UpdateRepository` needs two refreshes per update:
1. The first fetches `catalog.json` alone. An invalid, older, conflicting or already active generation, one over the reader's limits, or too little space ends the attempt before any record file is downloaded.
2. The second fetches the catalog again with every record file it names, all verified against one trusted state. If the catalog changed in between, the client starts over once, then defers with `REPOSITORY_CHANGED`.

The verified bytes are imported from memory: a reader-1 generation holds at most 32 MiB of record files, and `publisher/release/build_catalog.py` refuses to build more.

`HttpsFetcher` is the bridge's only network access:
- the repository's own https host and port only;
- no redirects and no caches;
- identity encoding;
- reads stopped at the cap plus one byte;
- 15 s connect and 30 s read timeouts, and a 2-minute deadline per request.

`TufTrustedRepository` maps the bridge's failure kinds:

| Kind | Result |
|---|---|
| `transport` | `Deferred(TRANSPORT)` |
| `clock` | `Deferred(CLOCK)` |
| `internal` | `Deferred(UNAVAILABLE)` |
| `rejected` | `Rejected(VERIFICATION_FAILED)` |
| `expired` | `Rejected(METADATA_EXPIRED)` |
| `not_listed` | `Rejected(NOT_LISTED)` |
| `too_large` | `Rejected(TOO_LARGE)` |
| `invalid_argument` | A programming error, thrown |

`SignedUpdateRoundTripTest` runs the nine signed fixture steps through the host library and local HTTPS. Memory on a device: *not evaluated*. The worst case is the 32 MiB of record files plus a copy as Java arrays while they cross JNI.

## Memory

On the host (x86_64 Linux, OpenJDK 21.0.13.1), this is the peak resident memory of one JVM per run, median of 7 (`os.wait4` rusage):

| Run | Peak RSS |
|---|---|
| Load the library only | 44.4 MiB |
| Full refresh and fetch, `valid` step 1 | 46.6 MiB |
| Full refresh and fetch, `root_rotation` step 1 | 46.6 MiB |

The refresh and fetch adds about 2.2 MiB for the vector repository, whose files are a few KiB. The worst case is bounded by the metadata limits above plus the requested targets, which are held in memory. **On a device: not evaluated.** The emulators that ran here since are no measure of a phone's memory.

## Licenses

The Android build links 90 crates (`cargo tree --target aarch64-linux-android -e normal,no-proc-macro`):

| License expression | Crates |
|---|---|
| MIT OR Apache-2.0, Apache-2.0 OR MIT, MIT/Apache-2.0 | 50 |
| Unicode-3.0 (ICU4X crates, via `url` → `idna`) | 15 |
| MIT | 7 |
| Unlicense OR MIT, Unlicense/MIT | 7 |
| ISC (`rustls-webpki`, `untrusted` 0.7.1 and 0.9.0) | 3 |
| Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT (`linux-raw-sys`, `rustix`) | 2 |
| (MIT OR Apache-2.0) AND Unicode-3.0 | 1 |
| Zlib OR Apache-2.0 OR MIT (`tinyvec`) | 1 |
| Apache-2.0 OR ISC OR MIT | 1 |
| BSD-3-Clause (`subtle`) | 1 |
| `aws-lc-rs` 1.19.0: ISC AND (Apache-2.0 OR ISC) | 1 |
| `aws-lc-sys` 0.47.0: ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) | 1 |

All are permissive, but several require their notices in the distributed app: aws-lc, the BSD-3-Clause and ISC crates, and the Unicode data. Since issue 14.3 the APK holds them: `tools/third_party.py` writes `third_party/NOTICES.txt` from what Cargo and Gradle report.

## Rejected alternatives

| Option | Why not |
|---|---|
| python-tuf on the device | Needs a Python runtime on Android. It serves instead as the publisher's tooling and the reference verifier for the vectors. |
| sigstore-java 2.4.0's embedded TUF client | Ships gRPC, netty-shaded, OAuth/Jetty and protobuf at runtime, with no standalone TUF artifact (Maven Central check in `docs/Execution_Plan.md`). Not evaluated further. |
| A TUF client written for this app | `CLAUDE.md` requires a maintained, tested trust implementation; a new one would be neither. Not evaluated. |
| tough's `http` feature (reqwest) | Would move network policy into native code. The app's fetcher keeps it in Java/Kotlin. |
| go-tuf through gomobile, other clients | Not evaluated |

## Open items

- **API 28 and API 37 runs.** `TufBridgeOnDeviceTest` has passed on emulators of both (above). It loads the library and calls it, but it refreshes nothing. A whole signed refresh, and the repeat after a restart, have run on the host only: on a device they need an update server that it reaches over HTTPS. The arm64-v8a library has not run at all, and needs a phone.
- **Production trust (issue 14).** No production root, keys or repository URL exist. Creating them, and the signing service, are maintainer decisions.
- **Closed in issue 06.** Each of these is done:
  - packaging and the CI cross-build (9539368);
  - the app's fetcher (`HttpsFetcher`, 3324aab);
  - the `expired` and `clock` kinds (6a3fb7d);
  - the feed rules: Ed25519 keys, a sha256 for every target, flat target names, no delegations, strictly increasing versions (`publisher/release/sign_feed.py`, a622b04).
- **Upstream reports.** The nested-name URL and the equal-version timestamp behavior could be reported to awslabs/tough. Posting is a maintainer decision.
