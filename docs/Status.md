# Status

## Resume point

- Branch `work/execution` is pushed to `Zfkirke0109/Galaxy-Guard` (public). `main` holds the unmodified handoff snapshot (commit 3e7bed9). The draft pull request into `main` could not be opened from this session: GitHub answered 403 "Resource not accessible by integration". Open it from the branch page, or reconnect GitHub for Claude and install the Claude GitHub App on the repository.
- Plan: `docs/Execution_Plan.md` (issues 01–14 in dependency order). Baseline: `docs/Implementation_Plan.md`.
- Done since checkpoint 2: CI runs the app's JVM tests and builds the instrumented tests (ef64e30). Issue 03, the update trust root, is done on the host: 979a9de, 7e2209f, f0f71ce and 744cfb1, plus the decision record `docs/Update_Client_Decision.md`. See checkpoint 3.
- Done since checkpoint 3: issue 05, the production evidence store, on the host: 4093c19 and 0726aaf. See checkpoint 4.
- Done since checkpoint 4: issue 06, the signed feed round trip, on the host: a622b04, 6a3fb7d, 0d66c4e, 3324aab and 9539368. See checkpoint 5.
- Done since checkpoint 5: issue 07, daily checks and manual refresh, on the host: e1aded0. See checkpoint 6. The security and compliance self-assessment that was asked for is in `docs/Security_and_Compliance.md`. It is not a certification; its open items are listed there and under Blockers.
- Done since checkpoint 6: issue 08, installed apps within declared scope, on the host: e399e86, c39840d, 52530d7 and 8051a3d. See checkpoint 7. The app now builds two channels: `base`, the default, and `inventory`, which adds `QUERY_ALL_PACKAGES`. Their APKs have new paths (below).
- Done since checkpoint 7: issue 09, trustworthy APK identity, on the host: 6d46893 (09.1), 6b0b551 (09.2 and 09.4), 89e44b8 (09.3) and 93be9d0 (09.5). See checkpoint 8. A picked APK now gets a signature section that names its signers. Snapshots of installed apps carry the signers Android verified; no screen shows them yet.
- Done since checkpoint 8: issue 10, detection beyond the seed, on the host: c471ec6 (10.1), 5fb16aa (10.2), 1c959de (10.3), 972c76e (10.4) and 1bfe0a6 (10.5). See checkpoint 9. One table in the engine, `EvidencePolicy`, decides every verdict. The project's rules (`rules/rules.json`, `ats-rules-v1`) supply evidence to it for picked files, for picked APKs whose signature verified and for installed apps, and the app words malware, surveillance-associated, potentially unwanted and the test marker apart. The shipped rule set is empty until the maintainer admits reviewed rules. The notice before the first check of installed apps now names everything a check reads, and a phone that accepted the first notice is asked again.
- Done since checkpoint 9: issue 11, archives, folders and review actions, on the host. See checkpoint 10. Issue 11.1. dc8e1ad: `ArchiveReader`, in the engine, lists a ZIP or APK file's members within the plan's limits, gives a reason for every member it does not read, and reports every way another reader could see something else. 7ddd997: `ArchiveScan` decides each member read whole as a file, against the same database and rules as a picked file. A finding in a member is kept with partial coverage when other members were not read, and "no known match" is said only when every member was decided and nothing about the archive is ambiguous. 8244b33: a picked file that starts like a ZIP, an APK included, has the files inside it listed from the private copy the scan already makes, within the scan's deadline. They are decided against the generation the file itself was checked against and shown under the result, each name with its invisible and formatting characters as code points. Saved screen state keeps only their verdict and coverage. The reader no longer calls the zero padding that apksig writes before an APK Signing Block unreferenced data. Then the first part of issue 11.2. 54e689a: `FolderReport`, in the engine, combines the documents a folder scan found as `ArchiveReport` combines an archive's members. A finding is kept whatever else was missed, "no known match" needs every document, every file inside one and every folder, and the whole folder is checked against one generation. Then the rest of issue 11.2. 1c5d932: "Scan a folder" opens the system folder picker and scans the chosen folder once, keeping no access to it afterwards. `DocumentTree` lists it through `DocumentsContract`, and `TreeScanner` checks each document as a picked file, the files inside a ZIP or APK included, within 16 levels, 2,000 entries and 10 minutes, against one generation and the rules as they were when the scan started. A document that its provider marks as virtual, incomplete or, on Android 17, not stored on the phone is never opened, and one that changed while it was read has no verdict. The result names the folder, counts the documents found and checked, names up to 10 findings with their paths and groups everything not checked by reason. Saved state keeps only the verdict, coverage and counts. Then issue 11.3. d186cf5: each result on the main screen gets a details button while it is held in memory. The details screen lists every finding and every name a result holds, past the main screen's limits, with guidance that the app only reads. For a check of installed apps it opens Android's own App Info screen for the app the user picks. For a finding that needs review or is high-confidence it previews a false-positive report, which leaves the phone only if the user taps "Share" and picks an app. Names are off by default, and then only the finding's own name is added. The result reaches the details screen through the app's memory only, never saved state, an intent or a file.
- Done since checkpoint 10: issue 12, measuring accuracy, on the host: e531392. See checkpoint 11. `tools/evaluate.py` keeps its v1 arithmetic and now also reads cohorts, truth categories, finding categories, clusters, digests, first-seen dates and exclusions. Before any metric it refuses a digest given twice, a cluster in both cohorts and a unit on the wrong side of the freeze cutoff. With the frozen feed's digest lists it reports the known, unseen-hash and unseen-family slices. Every rate gets a Wilson and a cluster-bootstrap interval, and the test cohort is checked against the release gates of `docs/Detection_and_Accuracy.md`. The report holds no unit identifier and is checked against `evaluation/results-schema.json` before it is printed. `evaluation/dataset-card.md` is the card to fill in for each evaluation. Only synthetic rows were scored. No accuracy figure is claimed until an independent, licensed corpus is evaluated, which is the maintainer's to arrange.
- Done since checkpoint 11: issue 13.1, a stop reaches the provider, on the host: 1134900. See checkpoint 12. A picked or listed document is now opened through its provider's own client, which passes the scan's stop on to the provider as a cancelled signal; Android's resolver open did not. A provider that ignores the signal holds one of 4 threads kept for opens, never the scan: 2 seconds after a stop the scan ends anyway, and a descriptor that arrives later is closed at once. The plan for the rest of issue 13 is "Refined in 13." in `docs/Execution_Plan.md`.
- Done since checkpoint 12: issues 13.2 and 13.5 on the host: 213ef84. See checkpoint 13. Google's Accessibility Test Framework now checks every screen on the JVM, in eight states and six looks each, and found that the main screen's four selectable status lines were under 48 dp tall; each now has a 48 dp minimum. `tools/device_check.py` runs a device check in one command: it reads only the five listed device fields, installs the commit's debug and test APKs with `install -r`, runs the suites and the performance harness, and writes a JSON record without the serial number. It never uninstalls, clears data or changes a setting.
- Done since checkpoint 13: issue 13.3, the performance harness, on the host: 0e50d58. See checkpoint 14. `ScanPerformanceTest`, an instrumented test, scans harmless generated data of 1, 32 and 256 MiB with the app's own reader, from the file's own descriptor and through a pipe, and records each run's time, throughput, extra memory and cached share and the time from a stop to the scan's end; it asserts the S26 budgets only when a run asks for them. No run is cold: an app cannot drop the page cache on a stock device, so each run records how much of its file was cached instead. It compiles for both channels and has not run on a device.
- Done since checkpoint 14: issue 13.4, the suites only a device can run, on the host: a6bfd53. See checkpoint 15. `FolderScanOnDeviceTest` scans a folder through the main screen, whole and with a stop during a slow open, and `ReviewScreensTest` opens the details, App Info and report screens over results held in memory, with a synthetic finding that needs review and no rule. The folder comes from `FixtureTreeProvider`, a documents provider in debug builds only, so no system picker is needed. Android requires it to be exported and to require `MANAGE_DOCUMENTS`; it has no roots, so no picker lists it. Release builds have neither the provider nor the tests. The same scans and screens also run on the JVM. Both instrumented tests compile for both channels. They have since run on emulators (checkpoint 16), not on a phone.
- Done since checkpoint 15: issues 13.6 and 14, on the host and on emulators: 9114e7a, 03b30d4, 8589a75, a1e3f37, cc85148, 681cb3a, f0681f0, d8e8a42, 9e65e8b, 85382b4 and 7087049. See checkpoint 16. Issue 13.6: a second CI job runs both channels' instrumented suites on emulators with Android 9, 11, 13 and 17, and with 16 KiB pages. Here, without hardware acceleration, both harmless fixtures gave the right result on Android 9, chosen in Android's own file picker, and on Android 17, through the test provider. Issue 14: a release can be prepared and rehearsed, and nothing has been released. Every library is locked to one version and one digest, and the build runs on one JDK and one Rust release. `third_party/` names everything that ships, with its license, and the app shows the licenses and its privacy policy. `tools/release_rehearsal.py` builds a commit twice in separate places, compares the APKs byte for byte, checks them against the release contract and signs them with a key that it deletes. `tools/withdrawal_drill.py` rehearses the correction of a wrong record, and the app now says when a source withdrew a record that matched. `tools/osv_scan.py` asks OSV about known vulnerabilities, and a workflow is set to repeat that every week. `SECURITY.md`, the privacy policy, the incident runbook, the changelog and `docs/Release_Checklist.md` are written, with a marked place for everything that only the maintainer can supply.
- Next step: all issues of the plan are done as far as they can be here. What is left is the maintainer's: GitHub's billing lock, which has stopped every CI job since 2026-12-19, the decisions at the top of `docs/Release_Checklist.md`, and the runs on the S26 Ultra in the list below. `python3 tools/check_release_docs.py` names every place in the documents that is still open.
- From 11.2, done on the host in 13.1: a stop now reaches the provider of a document being opened. An open that the provider does not end is given up 2 seconds after the stop, and since f0681f0 so is a read, a listing or a lookup. A real documents provider on the S26 still has to confirm it (step 8); `FolderScanOnDeviceTest` checks it on the phone with the debug provider (issue 13.4).
- The main screen shows up to 10 findings inside an archive or a folder and 5 names in each group; the details screen (11.3) lists them up to about 90,000 characters in all and counts the rest. Both cut each name to 100 characters, keeping its start and end.
- From 11.3, settled in 13.4: no harmless file gives a finding that a report can be made for, because the self-test marker is never offered. A debug-only rule would be a second rule path, which a release must never take, so `ReviewScreensTest` opens the report screen on the phone over a result held in memory, with a synthetic finding and no rule. By hand (step 9), the report screen still cannot be reached with harmless files.
- Waiting on a device: the fixture test, `DocumentScanTest` and `TufBridgeOnDeviceTest` (issues 01, 02 and 06), the status section (issue 07), the check of installed apps (issue 08), `InstalledSignersOnDeviceTest` and the signature section for a picked APK (issue 09), the rules line and the new notice (issue 10), the files inside a picked ZIP or APK (issue 11.1), the folder scan (issue 11.2), the details, App Info and report screens (issue 11.3), a stop that reaches the provider (issue 13.1), TalkBack, rotation and split-screen (issue 13.2), the performance harness (issue 13.3), `FolderScanOnDeviceTest` and `ReviewScreensTest` (issue 13.4), a run of `tools/device_check.py` (issue 13.5), and the licenses and privacy-policy screens with `NoticesOnDeviceTest` (issue 14.3). Much of this has run on emulators (checkpoint 16), but they work in software here, have no Samsung software and run the x86_64 library, so none of it stands for the S26. On a device with USB debugging and a debug build of the current commit (`docs/Verification.md` lists each gated commit's APK digests, 7087049's last):
  1. Uninstall any debug build made from 4093c19 to 6a3fb7d first, or clear its data: schema v2 changed in place in 0d66c4e, and those builds' databases do not match it.
  2. `adb install -r app/build/outputs/apk/base/debug/app-base-debug.apk` and `adb install -r app/build/outputs/apk/androidTest/base/debug/app-base-debug-androidTest.apk`. For the inventory channel, use the `inventory` APKs at the same places; installing one channel replaces the other, because they share an application ID.
  3. `adb shell am instrument -w com.zfkirke0109.threatscanner.test/androidx.test.runner.AndroidJUnitRunner`. This also runs `FolderScanOnDeviceTest` and `ReviewScreensTest` (issue 13.4) and `NoticesOnDeviceTest` (issue 14.3), which connects to the phone as a screen reader does while it runs and leaves the user's own accessibility services on. `ReviewScreensTest` presses keys, which takes the phone out of touch mode until it is next touched.
  4. Push `fixtures/self-test.txt` and `fixtures/ordinary.txt` to `/sdcard/Download/`, open the app, pick each file and compare the report with `python3 tools/scan.py <file>`.
  5. Under "Indicator data and updates", the default build shows generation 1 with its data date and says that it does not update. It shows no "Update now" button. A configured build needs a repository that the phone reaches over HTTPS with a certificate it trusts; none exists yet.
  6. Under "Installed apps", tap "Check installed apps" in each channel. The notice must appear first, and "Not now" must read nothing. After "Allow and check", the base channel's scope line counts only the apps Android shows it; the inventory channel's covers every app of the user. `ChannelScopeTest` in each channel's test APK checks the permission behind that line. Each result names the project rules' revision, "Project rules: revision 1". A phone that accepted the notice of an earlier build must show the current notice, which names the time of the last update, the signing certificates, permissions, services and receivers a check reads, before its next check.
  7. Copy `app/build/outputs/apk/base/debug/app-base-debug.apk` to `/sdcard/Download/`, pick it in the app, and compare the "App signature" section with `apksigner verify --print-certs` on the same file (build-tools 37.0.0): the same certificate SHA-256 digest, the package name `com.zfkirke0109.threatscanner` and version 1. Below it, "Files inside this archive" must say that every file inside was checked, with no known match in this database; `DocumentScanTest` checks the same. Then pick `fixtures/ordinary.txt` again: a file that is not an APK gets neither section.
  8. Scan a folder (issue 11.2). `adb shell mkdir -p /sdcard/Download/ats-folder/sub`, then push `fixtures/self-test.txt` and the base debug APK to `/sdcard/Download/ats-folder/` and `fixtures/ordinary.txt` to `/sdcard/Download/ats-folder/sub/`. Tap "Scan a folder", choose `ats-folder` and allow access. The result must name the folder, say that all 3 files were checked, lead with the self-test marker, and show no other finding. To check stopping, create many small files with `adb shell 'mkdir -p /sdcard/Download/ats-many && for i in $(seq 1 500); do echo $i > /sdcard/Download/ats-many/f$i.txt; done'`, scan `ats-many` and tap "Stop scanning the folder" while it runs: within about 2 seconds of the tap (issue 13.1), the result must say that you stopped the scan and group the files it did not check. A file in a cloud folder that is not downloaded must be listed as not stored on this phone, if its app reports that, and must stay undownloaded. Remove only the two test folders afterwards: `adb shell rm -r /sdcard/Download/ats-folder /sdcard/Download/ats-many`.
  9. Details (issue 11.3). Before removing the test folders in step 8, scan `ats-folder` again and tap "Folder details". The screen must list every document and finding, and say under "What you can do" that the app only reads. It must not offer "Report a false positive" for the self-test marker, nor "Open App Info" for a folder. Rotate the phone: the details stay. Press Home, run `adb shell am kill com.zfkirke0109.threatscanner`, and return to the app from recents: the details screen must say that the details were not kept. After a check of installed apps (step 6), "App check details" offers "Open App Info" only for apps with a finding or not checked whole; with no reviewed rules shipped, there may be none. If an app is offered, picking it must open Android's own App Info screen for that app and change nothing. By hand, the report screen cannot be reached with harmless files; `ReviewScreensTest` (step 3) opens it over a result held in memory (see the follow-up above).
  10. One command (issue 13.5). First run `python3 tools/device_check.py --plan`, which prints every command a run would send and asks the device nothing, and `python3 tools/device_check.py --fields-only`, which reads the model, SDK, ABI, verified boot state and page size, installs nothing and writes them to a JSON record under `build/device-check/`. Then `python3 tools/device_check.py --suite suites` does steps 2 and 3 for the base channel (`--channel inventory` for the other) and records the APK digests and each test's outcome. Then `python3 tools/device_check.py --suite harness` runs the performance harness alone (issue 13.3), in a process of its own, so that its first scan is the first in the process; add `--budgets s26` on the S26 to assert its budgets. It writes 289 MiB of harmless data into the app's cache, deletes it afterwards, and needs 768 MiB free beyond that: with less, it skips, or fails when budgets are asked for. Run it with the phone cool and in the same charging state each time: the record holds the thermal status, battery level and charging state at the start and the end. The tool stops before installing anything unless exactly one device is ready (`--serial` picks one) and both APKs are built. It never uninstalls: if an install fails, step 1's uninstall is the owner's decision.
  11. Accessibility (issue 13.2). Turn TalkBack on and move through the main screen, the notice before installed apps are checked, the details screen, the report screen, the licenses and the privacy policy. Every control must be reached and read with its label, and the file, folder and app-check status lines and the update warning must be read when they change. Then rotate the phone and use split-screen on each screen, in light and dark themes and at the largest font size: no control or result may be cut off or hidden under the system bars.

| Component | Status |
|---|---|
| Source, licensed seed, host tools and tests | Included. Host verification passes (see the checkpoint log). |
| Android APK build | The debug APKs of both channels build and lint passes (issues 01 and 08). They package the update bridge for arm64-v8a and x86_64 (issue 06). Every screen passes the Accessibility Test Framework's checks on the JVM, in light and dark themes at 100% and 200% text (issue 13.2). The unsigned release APKs of both channels are the same bytes from two separate builds, and pass the release check (issue 14). Signing them for people to install is the maintainer's. |
| Stock-device validation | Not started on the physical S26, which is blocked; see Blockers. On emulators, both harmless fixtures and most of the instrumented suites passed on Android 9 and Android 17 (issue 13.6, checkpoint 16). `tools/device_check.py` (issue 13.5) installs the debug APKs, runs the instrumented suites and records the outcome in one command, with ADB that the owner authorized, and runs the performance harness (issue 13.3), which measures throughput, memory and stops on the phone. The suites also scan a folder from a debug-only provider and open the review screens (issue 13.4). |
| Single-file scan contract | Engine, state machine, app wiring and `tools/scan.py` parity are done. The instrumented tests ran on Android 9 and Android 17 emulators, not on a phone (issues 02 and 13.6). Since issue 13.1 a stop reaches the document's provider. An open that it does not end is given up 2 seconds after the stop, and since f0681f0 so is a read, and in a folder scan a listing or a lookup. |
| Reproducible intelligence candidates | Done (issue 04): source registry, poll record, diff, gates and withdrawals. A live replay matched the seed byte for byte. |
| Update trust | tough 0.24.0 behind `native/tuf-bridge` is selected (issue 03, `docs/Update_Client_Decision.md`). It matches python-tuf on all 16 reference steps, and the upstream conformance suite passes 90 of 119 tests; each of the 29 expected failures has a recorded cause. Packaged in the APK for arm64-v8a and x86_64 (issue 06). The x86_64 library loaded and answered on Android 9 and Android 17 emulators; the arm64-v8a one has not run. Online activation needs a build with an update server (`updateRepository` and `updateRoot`), and there is no production root or repository URL yet. |
| Evidence store | Done on the host (issue 05): schema v2 with generations, atomic activation, withdrawals and reader pins, tested on Android's SQLite classes under Robolectric. The app looks digests up in it. |
| Signed feed and client updater | Done on the host (issue 06): the publisher builds and signs generations, and the app's client verifies them over HTTPS and activates them. The nine-step fixture feed passes end to end on the JVM. |
| Daily checks and status | Done on the host (issue 07). A configured build checks once a day and on "Update now" through one coordinator, and its status section shows the data date, the last verified check, the last attempt and the next check, with a warning after 72 hours. The default build has no repository, so installs hold only the bundled seed and say that they do not update, as an Android 9 emulator showed. Not run on a phone. |
| Installed apps | Done on the host (issue 08). "Check installed apps" checks each visible package's base and split APKs against one generation, reads a package that changed once more and then reports it as changed, and names the scope of every result. Before the first check, both channels show a notice and continue only on "Allow and check". Since issue 10.5 each package is also checked against the project's rules: its base APK as the release Android verified, with the permissions the package requests and the services and receivers it declares. The inventory channel adds `QUERY_ALL_PACKAGES`; publishing it on Google Play needs an approved declaration. The base channel's check ran whole on an Android 9 emulator. On an Android 17 one the inventory channel's named the one app of 136 whose APK is over the size limit. Not run on a phone. |
| APK identity | Done on the host (issue 09). A picked APK gets a signature section: apksig 9.5.3 checks a private copy of the bytes that were hashed, as the device's Android release would, and the section names the signers by certificate SHA-256, any keys a single signer rotated from, and the package name the APK gives only if Android would accept it. Snapshots of installed apps carry the signers Android verified, and the rules use them (issue 10.5); no screen shows them yet. A picked APK whose signature verified is checked against the rules as the release it declares. On emulators, the signers read for an installed app matched Android's own answer on Android 9 and Android 17, which read them in different ways. Not run on a phone. |
| Evidence decisions and rules | Done on the host (issue 10). One decision table in the engine, `EvidencePolicy`, decides every verdict (10.1). Rules in `rules/rules.json` (`ats-rules-v1`) are read by a strict, bounded reader in the engine and by `tools/check_rules.py` (10.2). Reports carry the decision's flags, and the app words each category and a disagreement apart (10.3). A picked file is checked against the bundled rule set, and a high-confidence result names what a reviewer confirmed (10.4). Installed apps and picked APKs whose signature verified are checked against it as releases, an installed app with its requested permissions and declared services and receivers (10.5). The shipped set is empty. Not run on a phone. |
| Archives, folders and review actions | Done on the host (issue 11). The engine's bounded reader (issue 11.1, first part). It reads only stored and deflated members, within 2,000 entries, one nested level, 32 MiB per member, 128 MiB in all, a 100:1 ratio after 1 MiB and 30 seconds. It names a reason for each member not read. It reports a local header that disagrees with the directory, an ambiguous or duplicate name, shared bytes or bytes no entry accounts for, and never resolves them. Each member read whole is decided as a file against the same database and rules as a picked file (issue 11.1, second part), and the archive's verdict keeps a member's finding with partial coverage. A picked file that starts like a ZIP has the files inside it listed from the private copy that was hashed, decided against the file's own generation and shown under its result (third part). The screen leads with a finding inside, or says that the files inside were not all checked, and never says "no known match" alone over them. The engine combines what a folder scan found, and "Scan a folder" checks every document in a folder the user chooses, the files inside its archives included, within 16 levels, 2,000 entries and 10 minutes, keeping no access to it afterwards (issue 11.2). Each result held in memory opens on a details screen that lists its findings and names, up to about 90,000 characters, with review guidance; a check of installed apps offers Android's own App Info screen for an app the user picks; and a finding that needs review or is high-confidence can be previewed as a false-positive report, which the user alone can share (issue 11.3). The app has no reporting address. On an Android 9 emulator, a folder chosen in Android's own picker was scanned whole, and the instrumented tests of the folder scan and the review screens ran there and on Android 17 (issue 13.6). Not run on a phone. |
| Security and compliance | Self-assessed against OWASP MASVS, plus a permission and exported-component audit for each channel, data flows, licenses and an OSV advisory check (`docs/Security_and_Compliance.md`). Debug builds alone export one more component, a documents provider for tests that requires `MANAGE_DOCUMENTS` (issue 13.4). This is not a certification: an App Defense Alliance MASA assessment needs an authorized lab and the maintainer's decision. Since issue 14 the app shows its third-party licenses and its privacy policy, the build checks every download against a digest, and `tools/osv_scan.py` looks for known vulnerabilities, every week once its workflow is on the default branch. Open items include the contacts in the privacy policy and in `SECURITY.md`, the recents-screen decision, which now also covers the details and report screens, the Play declaration for the inventory channel and where false-positive reports go. |
| Threat accuracy and public release | The evaluation tooling is done on the host (issue 12). `tools/evaluate.py` audits leakage, slices by the frozen feed, gives Wilson and cluster-bootstrap intervals and checks the release gates, and its report holds no unit identifier and is checked against a closed schema. It has scored synthetic rows only. No accuracy figure is claimed: that needs an independent, licensed corpus and a partner, which are the maintainer's to arrange (`docs/Execution_Plan.md`, section 10, item 7). |
| Release preparation | Done on the host (issue 14), with disposable keys: fixed inputs, a list of everything that ships with its license, a release check, a rehearsal, a withdrawal drill, two CI workflows and the documents. Nothing was released. The signing key, the update server and its keys, the app's name and the contacts are the maintainer's (`docs/Release_Checklist.md`). |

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

### 2026-12-05 · Issue 07, checkpoint 6

**Issue 07: daily checks and manual refresh (done on the host; device runs blocked)**

All steps are in e1aded0.

| Step | Failing test first | Result |
|---|---|---|
| 07.1 scheduler | `UpdateSchedulerTest`: 6 of 6 failed against a stub. Afterwards, planted bugs each failed the tests aimed at them: the `CANCEL_AND_REENQUEUE`, `KEEP` and `REPLACE` policies, linear backoff, and a manual check that ignored the network preference. | `UpdateScheduler` keeps one unique 24-hour periodic check under `ExistingPeriodicWorkPolicy.UPDATE`, so scheduling again at every start never moves the next check. It needs a network, or an unmetered one if the user asks, plus storage and battery that are not low. Backoff is exponential from 30 minutes. "Update now" is unique one-time work under `KEEP`, so taps do not pile up. |
| 07.2 worker | `UpdateWorkerTest`: 5 of 5 failed against stubs. | `UpdateWorker` runs through `UpdateCoordinator`, the process's single writer. The coordinator records every attempt, including one that throws. Only a deferred daily check is retried, at most 4 times (30, 60, 120 and 240 minutes); after that it waits for its next period. A manual check reports a deferral. Rejected content is not retried. A build without a repository cancels the checks an earlier build scheduled. |
| 07.2 permissions and privacy | `test_android_starter_manifest_scope` and `test_work_manager_initializes_on_demand` failed (2 of 46). `MergedManifestPermissionsTest` failed until `INTERNET` was declared, and again until WorkManager's foreground service was removed. A planted exported receiver failed its exported-component check. `HttpsFetcherTest.requestsNameOnlyTheClient` got `Java/21.0.13.1` instead of `ThreatScannerUpdate/1`. | The merged manifest requests `INTERNET`, `ACCESS_NETWORK_STATE`, `WAKE_LOCK` and `RECEIVE_BOOT_COMPLETED`, plus androidx.core's signature permission. `FOREGROUND_SERVICE` and `SystemForegroundService` are removed. Only the launcher and three components guarded by system-only permissions are exported. WorkManager starts on demand with the app's configuration. Update requests carry a fixed User-Agent and no cookies. |
| 07.3 status | `UpdateStatusTextTest`: 4 of 4 failed against a stub, then 1 of 4 for the verified-until line. `MainActivityUpdatesTest` failed on an empty section. | The main screen gains an "Indicator data and updates" section. It shows the generation and its data date; each source's count, revision and date; the last verified check and when its signed metadata expires; the last check and its outcome in plain words; and the next eligible check. It warns after 72 hours without a verified check, counted from the first start until a check is verified. It has "Update now" and the unmetered switch. A build without a repository says that it does not update and shows no controls. |
| 07.4 concurrency | `UpdateWorkerConcurrencyTest` passed on its first run, because the coordinator and worker already existed. Three planted bugs failed it. With the coordinator's lock removed, or both locks removed, the test timed out waiting for the checks to overlap at the coordinator. One more retry left 5 attempts where a reset was expected. | Through the real client, with the signed fixture feed over local HTTPS, a daily and a manual check started together overlap. Generation 2 activates once: the record file is downloaded once, and the later check finds the data current. With the network lost, generation 2 and its dates keep answering scans. Meanwhile the daily check backs off 30, 60, 120 and 240 minutes, then waits a full period. |
| 07 app wiring | `UpdateConfigTest` (3 of 5) and `AppUpdatesTest` (3 of 4) failed against stubs. Then `AppUpdatesTest` (1 of 4, start) and `ThreatScannerAppTest` failed; the latter with `NoSuchMethodException` from WorkManager's default worker factory. | `-PupdateRepository` and `-PupdateRoot` put `update/repository.txt` and `update/root.json` in the assets. `AppUpdates` builds the repository on the first attempt, on a worker thread, and keeps TUF metadata in `noBackupFilesDir/tuf`. It schedules at every start of a configured build and never starts WorkManager in an unconfigured one. **Milestone:** `AppUpdatesTest.theDailyCheckUpdatesFromTheSignedRepository` runs through the app's own wiring. The scheduled daily check activates generation 2, and a day later generation 3. |

**Security and compliance review.** This review was asked for on 2026-12-05. It is recorded in `docs/Security_and_Compliance.md`, and it is a self-assessment, not a certification.
- **OWASP MASVS.** The review covers all 24 controls.
  - Not applicable: AUTH (no accounts) and PLATFORM-2 (no WebView).
  - Not implemented: RESILIENCE (no secrets to protect; scope is the maintainer's decision).
  - Open: CODE-1 (`minSdk` 28) and CODE-2 (no forced app update).
  - The TLS connection is not pinned. TUF pins the content to the publisher's keys.
- **Least privilege.** The app requests no runtime permissions. The foreground service and its permission are removed. Both merged-manifest guards are tests.
- **Privacy.** There are no identifiers, analytics or uploads, and the update requests carry a fixed User-Agent. Neither backup nor device transfer can take app data, and the source search finds no logging. The update host still sees each request's IP address and time.
- **Known vulnerabilities.** On 2026-12-05, OSV returned no advisories for the 63 Maven modules on `releaseRuntimeClasspath` or the 90 crates that the Android bridge links.
- **Licenses.** All 63 Java and Kotlin modules are Apache-2.0, and the crates are permissive (decision record). The APK does not yet carry third-party notices, so issue 14 must add them before any public release.
- **Certification.** App Defense Alliance MASA builds on MASVS. An authorized lab performs the assessment, and a certification is valid for 365 days. Choosing a lab and level is the maintainer's decision. The production host and keys, the notices, a privacy policy, a signed release and S26 results must come first.

Gate at e1aded0, from scratch (`--rerun-tasks`) with JDK 21:
- `python3 tools/verify.py`: 72 Python tests (10 skipped without python-tuf), 69 Java engine checks in 9 tests.
- The python-tuf suites, as in checkpoint 5: 28 tests passed, none skipped.
- `./gradlew :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed:
  - The app ran 94 JVM tests and `:update` ran 13, with no failures.
  - Checkpoint 5's 62 app tests gain 32: `UpdateSchedulerTest` 6, `UpdateWorkerTest` 5, `UpdateWorkerConcurrencyTest` 2, `UpdateConfigTest` 5, `AppUpdatesTest` 4, `UpdateStatusTextTest` 4, `MergedManifestPermissionsTest` 3, `ThreatScannerAppTest` 1, `MainActivityUpdatesTest` 1 and `HttpsFetcherTest` 1.
  - Lint: 0 errors, 7 warnings, the same as checkpoint 5. The five warnings the new preferences code raised were fixed.
- `zipalign -c -P 16 4` accepted the debug APK.

Artifacts at e1aded0 (clean builds, JDK 21):
- Debug APK: SHA-256 `b9f3c54404ac306f557200ccd24047013b93d146a6a8d47f085adb640b45ae83`, 15,441,916 bytes, the same from two clean builds. It is 1,524,160 bytes larger than at checkpoint 5, for WorkManager, Room, androidx.startup and their dependencies. It holds no update configuration.
- Test APK: SHA-256 `e54dde04587335bda38597abfcf701639a50250d5c157fd06e291a1d7e7819c2`.
- The bridge libraries are unchanged (`3913a3b0…` and `fe79a81d…`) and stored uncompressed.
- A configured build carries `assets/update/root.json` and `assets/update/repository.txt`.
  - It was made with `-PupdateRepository=https://feed.invalid/ -PupdateRoot=publisher/release/feed-fixtures/trusted_root.json`.
  - `root.json` is 1,912 bytes, identical to the fixture root. `repository.txt` holds `https://feed.invalid/` and a newline.
- The build refused each of these, with a message naming the fix:
  - only one of the two properties
  - an http URL
  - a URL without a trailing slash
  - either property with `-PtufBridge=off`
  - a JSON file whose `_type` is not `root`

Commands:
```bash
./gradlew :app:testDebugUnitTest --tests 'com.zfkirke0109.threatscanner.updates.*' --tests 'com.zfkirke0109.threatscanner.*Update*' --tests 'com.zfkirke0109.threatscanner.MergedManifestPermissionsTest' --tests 'com.zfkirke0109.threatscanner.ThreatScannerAppTest'
./gradlew :app:assembleDebug -PupdateRepository=https://feed.invalid/ -PupdateRoot=publisher/release/feed-fixtures/trusted_root.json
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
./gradlew :app:dependencies --configuration releaseRuntimeClasspath
```

**Decisions**
- **Verified checks.** Only `Activated` and `AlreadyCurrent` count as a verified check. Deferred and rejected attempts are shown, but they do not reset the 72-hour warning. Before the first verified check, the 72 hours count from the first start that scheduled checks, so a new install does not warn at once.
- **Retries.** A deferred daily check is retried 4 times, the last about 7.5 hours in, and then waits for its next period instead of failing. A manual check is not retried, because the user is watching and can ask again. Rejected content is never retried.
- **Configuration.** The update path is set at build time, not at run time. A build cannot point the app at another repository or root after installation. `UpdateConfig` checks the URL again at run time.
- **Writes.** An attempt's status is committed synchronously on the worker thread, before the worker reports back. The first-start time is written in the background, so the main thread does no disk write.
- **Foreground work.** No worker runs in the foreground, so WorkManager's foreground service and `FOREGROUND_SERVICE` are removed. A later need for expedited work must add them back on purpose: `MergedManifestPermissionsTest` would fail otherwise.
- **Free space.** Moving the free-space check to `StorageManager.getAllocatableBytes` stays open and moves to issue 13, because only a device can verify it.

**Blockers**
- **Device runs.** The fixture test, `DocumentScanTest`, `TufBridgeOnDeviceTest` and the status section need a device or an emulator with KVM, as in checkpoint 3.
  - A configured build on a phone also needs an HTTPS repository with a certificate that the phone trusts.
- **Production update path.** The production update host and the TUF root keys are the maintainer's to choose. Until then no shipped build updates.
- **Certification and disclosures.** Formal certification, the privacy policy and the Play Data safety answers are maintainer decisions (`docs/Security_and_Compliance.md`).
- **CI.** The CI changes are still unobserved on GitHub Actions, because `api.github.com` is blocked here.

### 2026-12-05 · Issue 08, checkpoint 7

**Issue 08: installed apps within declared scope (done on the host; device runs blocked)**

| Step | Failing test first | Result |
|---|---|---|
| 08.1 package scan (e399e86) | `PackageScanTest`: 11 of 11 failed, because the classes were missing. Afterwards, four planted bugs each failed it: no retry, no change check, "no known match" on partial coverage, and no cancellation check. | `PackageScan` hashes a package's base APK and every split whole, between two snapshots of its version code, last update time and APK paths. A package that changed is read once more, and a second change is reported with the new reason `CHANGED`. A package that is gone is `UNAVAILABLE`. `PackageReport` keeps one report per APK, so a finding names its split. An APK that was not read lowers the coverage to partial, keeps its own reason and never hides a finding. "No known match" needs every APK, all checked against one generation. |
| 08.2 the check on the main screen (c39840d) | `SplitInventoryTest` (10), `InventoryControllerTest` (7), `InventoryScopeTest` (2), `InventoryTextTest` (5) and `MainActivityInventoryTest` (1) failed, because the classes were missing. Two planted bugs failed them: a lookup that pinned the store for each file, and keeping the package that was being read when the check stopped. | "Check installed apps" lists the current user's visible packages and checks each against the generation that was active at the start, through one pinned reader. Stopping, by the user or at the 10-minute limit, keeps what was checked and counts the apps not reached. The result names each finding's app, version, APK and source. It lists every app that was not fully read, with each missed APK and its reason, and it states its scope. Results stay in memory; saved state holds only whether a check was running. |
| 08.3–08.4 channels (52530d7) | `test_only_the_inventory_channel_requests_broad_package_visibility` and `test_ci_checks_and_keeps_the_apk_of_each_channel` (2 of 2). Then `MergedManifestPermissionsTest` in the inventory channel, with `QUERY_ALL_PACKAGES` missing. Then the four debug-named tasks, which Gradle called ambiguous once the flavors existed. | A `channel` flavor dimension: `base`, the default, and `inventory`, which adds `QUERY_ALL_PACKAGES` in `app/src/inventory/AndroidManifest.xml`. `MergedManifestPermissionsTest` runs once per channel. `testDebugUnitTest`, `lintDebug`, `assembleDebugAndroidTest` and `connectedDebugAndroidTest` run both channels, so the documented commands, CI and the master prompt keep working. CI checks and keeps both APKs. `ChannelScopeTest`, a device test in each channel, compiles. |
| 08.5 notice and consent (8051a3d) | `InventoryDisclosureTest` (6) and `InventoryConsentTest` (2) against a stub: 7 of 9 failed. Then `aQuickSecondTapOpensNoSecondNotice` failed until the guard was added. Seven planted bugs were each caught: consent never kept, "Allow" not recording it, "Not now" or leaving the notice counted as consent, the notice outliving its screen, any earlier notice counting, and the two texts swapped. | Before the first check, both channels show "Check installed apps?". The notice says what is read and how it is used, and that the app does not save, upload or share the list of apps or the results. Only "Allow and check" is consent. It is kept as the notice's version in app-private preferences, so a changed notice asks again. "Not now", back, a tap outside and closing the screen read nothing. |

**Policy check.** Google Play Console Help, "Use of the broad package (App) visibility (QUERY_ALL_PACKAGES) permission", read on 2026-12-05:
- "Permitted uses include device search, antivirus apps, file managers, and browsers." Use needs the Permissions Declaration Form and a justification for why a less broad way to see apps will not do.
- "Play regards the inventory of installed apps queried from a user's device as personal and sensitive information." Apps that hold the permission "must comply with the User Data policies, including Prominent Disclosure and Consent Requirement".
- The page lists no exception for processing on the device. Step 08.5 follows from it.

**Release manifests.** `./gradlew :app:processBaseReleaseManifest :app:processInventoryReleaseManifest`:
- The base channel requests `ACCESS_NETWORK_STATE`, `INTERNET`, `RECEIVE_BOOT_COMPLETED`, `WAKE_LOCK` and androidx.core's signature permission. The inventory channel requests the same plus `QUERY_ALL_PACKAGES`.
- Neither has a `<queries>` element. Both export the launcher activity and the same three components that need system-only permissions. Neither has the fixture provider, is debuggable or allows backup.

Gate at 8051a3d, from scratch (`--rerun-tasks`) with JDK 21:
- `python3 tools/verify.py`: 74 Python tests (10 skipped without python-tuf), and 179 Java engine checks in 20 tests. Checkpoint 6 had 69 checks in 9 tests; `PackageScanTest` adds 11 tests.
- `./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed:
  - The app ran 128 JVM tests in each channel, and `:update` ran 13, with no failures. Checkpoint 6's 94 app tests gain 34: `SplitInventoryTest` 10, `InventoryControllerTest` 7, `InventoryDisclosureTest` 7, `InventoryTextTest` 5, `InventoryScopeTest` 2, `InventoryConsentTest` 2 and `MainActivityInventoryTest` 1.
  - Lint: 0 errors and 7 warnings in each channel, the same as checkpoint 6. A new `UseKtx` warning in `InventoryConsent` was fixed.
- `zipalign -c -P 16 4` accepted both channels' APKs.

Artifacts at 8051a3d (two clean builds, JDK 21, identical):
- Base debug APK `app/build/outputs/apk/base/debug/app-base-debug.apk`: SHA-256 `815bc2eb69af34366b569f9d0ee84eea6d0eb97b5c70a4d07a87b41321244b34`, 15,529,315 bytes. That is 87,399 bytes more than checkpoint 6's single APK.
- Inventory debug APK `app/build/outputs/apk/inventory/debug/app-inventory-debug.apk`: SHA-256 `626be50c67d624193e5e817e493b53e64834e7057a0081dc546b03e0fec06453`, 15,529,355 bytes.
- Test APKs: base `9b07e1c35cd1c313785cd4125d1ad5a0dc967439f37eb8458e1359f8bf236899` (939,964 bytes), inventory `a7042e565ac73b16c7b79021b6088975326c8b0faaaff9eecccdf826fecdcb98` (939,868 bytes).

Commands:
```bash
./gradlew :app:testBaseDebugUnitTest --tests '*MergedManifestPermissionsTest' --tests '*InventoryScopeTest' :app:testInventoryDebugUnitTest --tests '*MergedManifestPermissionsTest' --tests '*InventoryScopeTest'
./gradlew :app:testBaseDebugUnitTest --tests '*InventoryDisclosureTest' --tests '*InventoryConsentTest' --tests '*MainActivityInventoryTest'
./gradlew :app:processBaseReleaseManifest :app:processInventoryReleaseManifest
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
```

**Decisions**
- **Channels.** The channels are product flavors with one application ID, and `base` is the default. Each channel gets its own merged manifest and its own test run, and either can become the published app. On one phone, installing one channel replaces the other.
- **Debug-named tasks.** Four aggregate tasks keep `:app:testDebugUnitTest`, `:app:lintDebug`, `:app:assembleDebugAndroidTest` and `:app:connectedDebugAndroidTest` meaning "every channel". Without them, the commands in the docs, in CI and in `prompts/Claude_Master_Prompt.md` would fail as ambiguous.
- **The whole suite in both channels.** It costs about 25 seconds per channel, and it catches behavior that depends on the merged manifest.
- **The notice in both channels.** The base channel also reads a list of installed apps, and one flow is simpler to test and to explain.
- **Consent per notice, not per check.** A notice at every check would teach users to tap through it. Consent is not backed up or transferred. There is no in-app way to withdraw it, but it only lets the user start checks: nothing is read until they tap "Check installed apps".
- **Scope on a device.** Robolectric grants no permission, so the JVM tests cover both scope texts by granting it themselves. `ChannelScopeTest` checks each channel's actual grant on a device: the inventory channel holds `QUERY_ALL_PACKAGES` from installation, because its protection level is normal.
- **No `<queries>` in the base channel.** It keeps the visibility Android grants by default, and its results say so.

**Blockers**
- **Device runs.** The issue 08 checks on a phone join the list from checkpoint 6: the notice, both channels' scope lines and `ChannelScopeTest`. No device or emulator with KVM is available here.
- **Play declaration.** Publishing the inventory channel on Google Play needs the maintainer's Permissions Declaration Form (open item 7 in `docs/Security_and_Compliance.md`).
- **CI.** Still unobserved on GitHub Actions, because `api.github.com` is blocked here. The workflow now checks and keeps both channels' APKs.

### 2026-12-06 · Issue 09, checkpoint 8

**Issue 09: trustworthy APK identity (done on the host; device runs blocked)**

| Step | Failing test first | Result |
|---|---|---|
| 09.1 signer sets (6d46893) | `SignerSetTest` and `PackageIdentityTest` against stubs: 14 of 34 engine tests failed. The golden digests come from Python's `hashlib`. Nine planted bugs were each caught, among them a set digest without its version line, a canonical form in any order, uppercase digests, a subset of the signers, a past signer, an unchecked split and a similar name confirming an identity. | `SignerSet` names the certificates that sign an APK by the SHA-256 of their DER encoding, sorted and unique, in the canonical form `ats-signerset-v1`, with a set digest for the evidence store's index; only the exact canonical form parses. `SignerIdentity` keeps the current signers, a single signer's rotation history and the unverified states apart, and combines a base APK with its splits. `PackageIdentity` confirms only a verified identity of the same package whose current signers are exactly the expected set. |
| 09.2 and 09.4 APK files (6b0b551) | `SignerIdentityTest` and `ApkIdentityLimitsTest` against a stub: all 20 tests of that run failed; both grew to 15 and 10 tests before the commit. Twelve planted bugs were each caught, among them apksig's own summary of the signers, a development-release rotation applied to a release build, every APK checked from Android 9, no size limits, no time budget, and apksig's answer winning over a stop. | `ApkIdentityInspector` checks an APK file with apksig 9.5.3 for every platform from the APK's own minimum, or Android 9, up to the device's, and takes the signers that the device's platform uses. A name and version are reported only with a verified signature. Before apksig reads a file, the check refuses one over 256 MiB, and a central directory, APK Signing Block or whole-read entry over 16 MiB; a guard stops it on cancellation, interruption or after 30 seconds, at least every 64 KiB. The test APKs are generated harmless templates, signed at test time with keys that are never stored; `tools/make_test_apks.py --check` keeps the templates honest, and CI runs it. |
| 09.3 installed apps (89e44b8) | Two `PackageScanTest` checks failed on a stub (2 of 35 engine tests), and `InstalledSignersTest` failed 6 of 7. Nine planted bugs were each caught. Dropping `GET_SIGNING_CERTIFICATES` went unnoticed at first, because Robolectric returns signers whatever the flags; the test shadow `SignersOnRequest` returns them as Android does, only when asked, and catches it. | A snapshot of an installed package holds the signers Android verified when it installed the package: every current signer and, for a single signer, the keys it rotated from, oldest first. A history that does not end in the current signer, or names a certificate twice, is left out. A signer change between the snapshots before and after a read counts as a change. `InstalledSignersOnDeviceTest` checks on a device that Android confirms each reported signer. |
| 09.5 a picked APK's signature on screen (93be9d0) | `ApkStagingTest` (10), `PickedFileTest` (11), `ApkTextTest` (9), three `ScanControllerTest` checks and one `SignerIdentityTest` check against stubs: 24 of 59 failed. Thirty planted bugs, one at a time, were each caught, among them no free-space check, exactly the reserve counted as enough, a stopped or partial copy kept or offered, a file that is not a ZIP copied, skipped bytes bypassing the copy, a failed write failing the read, a check after an incomplete scan, the hash reading the file instead of the copy's stream, a budget past the scan's deadline, a ZIP without a manifest called an invalid APK, a restored report forgetting its check, any package name shown and the screen leaving the check out. | While the scan hashes a picked file, `ApkStaging` copies it into the app's cache, once its first four bytes show a ZIP local file header. After a complete scan, `ApkIdentityInspector` checks that copy: the bytes the digest describes, which no other app can change in between. The copy stops below 768 MiB of free space or on a failed write without stopping the hash, is offered only whole, and is deleted when the check ends; leftovers from a process that died are deleted before the next copy. A ZIP without `AndroidManifest.xml` at its root is not an APK and gets no section. The result names the signers, any earlier keys oldest first, and the package name the APK gives only if Android would accept it, with the caution that a name and a valid signature prove nothing about safety. Saved state keeps only that an APK was checked. `DocumentScanTest.aPickedApkIsCheckedAsAndroidChecksIt` compares this app's own APK, picked like a download, with what Android reports for it. |

**Primary sources.** AOSP `main` on android.googlesource.com, read 2026-12-06, also recorded in `docs/Execution_Plan.md`:
- `DeviceStorageMonitorService` clears cached data when usable space falls below 150% of the low-storage threshold, back up to 200%. `StorageManager` sets that threshold to the lesser of a percentage of the volume and `DEFAULT_THRESHOLD_MAX_BYTES`, 500 MiB, unless settings override them. A copy that keeps 768 MiB free therefore stays out of that range on default settings.
- `FrameworkParsingPackageUtils.validateName`: segments of ASCII letters, digits and underscores that each start with a letter, at least one dot for a package, and a valid file name of at most 223 characters (`MAX_FILE_NAME_SIZE`).

Gate at 93be9d0, from scratch (`--rerun-tasks`) with JDK 21:
- `python3 tools/verify.py`: 75 Python tests (10 skipped without python-tuf), and 299 Java engine checks in 35 tests. Checkpoint 7 had 179 checks in 20 tests; issue 09's engine tests add the rest.
- `python3 tools/make_test_apks.py --check`: the 3 test APK templates match aapt2's output.
- `./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed:
  - The app ran 194 JVM tests in each channel, and `:update` ran 13, with no failures. Checkpoint 7's 128 app tests gain 66: `SignerIdentityTest` 16, `ApkIdentityLimitsTest` 10, `InstalledSignersTest` 7, `ApkStagingTest` 10, `PickedFileTest` 11, `ApkTextTest` 9 and three `ScanControllerTest` checks.
  - Lint: 0 errors, with 8 warnings in the base channel and 7 in the inventory channel. Against checkpoint 7's 7 in each, the base channel adds `NewerVersionAvailable`: BouncyCastle 1.87 is out, and 1.86 is a test-only dependency. Lint looks versions up online and reported it in one channel only. The `UsableSpace` warning that `ApkStaging` would add is suppressed with its reason (Decisions).
- `zipalign -c -P 16 4` accepted both channels' APKs and both test APKs.

Artifacts at 93be9d0 (two clean builds, JDK 21, identical):
- Base debug APK `app/build/outputs/apk/base/debug/app-base-debug.apk`: SHA-256 `84ba610815ee5c3268af8da5fd2ebdc86445957ae554183101493650c307c294`, 16,077,883 bytes. That is 548,568 bytes more than checkpoint 7's; apksig 9.5.3 is the one new runtime library.
- Inventory debug APK `app/build/outputs/apk/inventory/debug/app-inventory-debug.apk`: SHA-256 `af7ecdf23e2379fd324c383a9ae10f1e8f2bd53209bccfcc7100f41ea4a879b9`, 16,077,923 bytes.
- Test APKs: base `2652dbdacb986503e5e6ca4f0c77bfff4da2daaf0df3b44571772e77237274bf` (948,938 bytes), inventory `5efe68a2098561d918c1fed72734a87bf056e52ca286407b2fb8cbe38eb94af5` (948,834 bytes).

Commands:
```bash
python3 tools/make_test_apks.py --check
./gradlew :engine:check
./gradlew :app:testBaseDebugUnitTest --tests '*SignerIdentityTest' --tests '*ApkIdentityLimitsTest' --tests '*InstalledSignersTest'
./gradlew :app:testBaseDebugUnitTest --tests '*ApkStagingTest' --tests '*PickedFileTest' --tests '*ApkTextTest' --tests '*ScanControllerTest'
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
```

**Decisions**
- **The signers the device uses.** apksig verifies the APK for every platform from its minimum SDK, or 28, up to the device's, and the identity is the signer set of the device's platform. apksig's own summary can name a signer that the device does not use, for an APK with SDK-targeted signers (scheme v3.1).
- **Sets, not certificates.** An identity is confirmed only by the exact current signer set of a verified APK of the same package. A name, a certificate found only in the rotation history and a signer shared with another set never confirm one. Only a single signer has a rotation history, as in Android.
- **Bounds before apksig.** apksig reads some structures whole and inflates every entry a JAR signature covers, so the check sizes the file and those structures first and runs under its own budget and cancellation.
- **Generated test APKs.** The repository holds unsigned templates and the manifests they come from, never keys or signed APKs. Each test run makes its own keys.
- **Copy while hashing.** The scan and the signature check read one stream of bytes, so they describe the same file even if the provider changes it, and the provider is read once. Copying first and hashing the copy would make the verdict depend on free space; alongside the hash, a full phone still gets its verdict.
- **What starts a copy.** Only the file's first four bytes, a ZIP local file header. A provider's name, size and MIME type are data it chose. Whether a ZIP is an APK is then decided as apksig decides it: by an entry named exactly `AndroidManifest.xml` at the root.
- **Free space.** The copy measures `getUsableSpace` and keeps 768 MiB free. `getAllocatableBytes` would count other apps' caches as free and could make Android clear them for a copy needed for seconds. Lint's `UsableSpace` warning is suppressed on that one parameter, with the reason.
- **Time.** The check gets 30 seconds, but never past 110 seconds after the scan began, so the scan's 120-second timeout cannot take its verdict.
- **What the screen shows.** Signer digests in full, and a package name only with a valid signature and only if it passes the AOSP rule, which leaves out text such as bidirectional controls, spaces and line breaks. Every verified result ends with the caution that a valid signature does not make an app safe.
- **Saved state.** Process death keeps the scan's report and a flag, not what the APK said. The restored screen asks the user to choose the file again.

**Blockers**
- **Device runs.** `InstalledSignersOnDeviceTest` and `DocumentScanTest.aPickedApkIsCheckedAsAndroidChecksIt` join the list from checkpoint 7. They compile, but no device or emulator with KVM is available here.
- **Android 9 to 12.** Before Android 13, installed apps' signers are read through the deprecated `getPackageInfo(String, int)`. Robolectric here has only the Android 17 platform jar, so only the Android 13+ branch runs on the JVM. The older branch needs an emulator or device at API 28–32 (issue 13).
- **Installed apps' signers on screen.** The snapshots carry them, but no screen shows them yet. Issue 10's rules are their first use.
- **CI.** Still unobserved on GitHub Actions; the workflow now also runs `tools/make_test_apks.py --check`.

### 2026-12-07 · Issue 10, checkpoint 9

**Issue 10: detection beyond the seed (done on the host; no reviewed rules ship; device runs blocked)**

| Step | Failing test first | Result |
|---|---|---|
| 10.1 one evidence table (c471ec6) | `EvidencePolicyTableTest` against a stub table: 27 of 62 engine tests failed. Thirty-eight planted bugs were each caught after two gaps were closed (Verification). | `EvidencePolicy` decides every verdict: withdrawals first, a known-good release sets aside weaker evidence, a disagreement is a review with both sides, and high confidence needs a reviewed exact file or release promoted by a reviewer outside the source's group. A lone permission, a copied name or a duplicated upstream report never reaches it. `DocumentScan` takes its verdicts from the table; the only outcome that changed is the test marker listed by a source, now a disagreement. |
| 10.2 rules (5fb16aa) | `RuleSetTest` against a stub reader: 14 of 83 engine tests failed. | `rules/rules.json` in the `ats-rules-v1` format, read by a strict, bounded reader in the engine and by `tools/check_rules.py`. 132 invalid and 7 valid vectors hold both readers to the same messages and summaries; 170,000 fuzzed rule sets found no difference. 76 planted bugs were each caught. |
| 10.3 categories (1c959de) | `ReportTextTest` and `InventoryTextTest` against the old wording, which read every review as an Échap listing, and `ScanReportTest` against a report without flags. | A report carries its decision's flags (`ScanReport` v2), and the app words malware, surveillance-associated, potentially unwanted and the test marker apart. A disagreement says so and lists both sides. 35 planted bugs were each caught. |
| 10.4 rules in a picked file's scan (972c76e) | The engine failed to compile against the new API (30 errors), `tests/test_reference.py` had 11 failures and 23 errors, and the app's tests failed to compile (`BundledRules`, `PickedFile.check`); `ReportTextTest`, `ScanControllerTest` and `InventoryTextTest` then failed on their assertions. | The build bundles the rule set; a picked file is checked against it; a report names the revision (`ScanReport` v3) and carries each rule's explanation, review and confirmation; a high-confidence result names what a reviewer confirmed. 20 hand-written decision vectors hold the engine and `tools/scan.py` to the same reports. 63 planted bugs were each caught. |
| 10.5 rules for installed apps and APK releases (1bfe0a6) | `PackageRulesTest` failed to compile against `PackageSnapshot` and `PackageScan` (11 errors). The app's tests failed to compile (16 errors: `InventoryResult.rules`, `InventoryScan`'s rules); with only those signatures added, 15 of 70 targeted tests failed on their assertions: `InstalledRulesTest` (4), `InventoryTextTest` (6), `PickedFileTest`, `ReportTextTest`, `InventoryDisclosureTest` (2) and `InventoryConsentTest`. | See below. |

**10.5 in detail.** A check of installed apps reads the bundled rules before it reads any package; if they cannot be read, no app is checked and the result says that the indicator data or the project's rules could not be read. A package's base APK is decided as the release Android verified when it installed the package (its name, exact current signers and version code) when Android reports verified signers for a valid package name, together with the permissions the package requests and the manifest signals of every service and receiver it declares, enabled or not. Each split is decided as a file, so a package's release counts once. `PackageSnapshot` holds the permissions and signals, so a change to them between the snapshots taken before and after reading a package counts as a change. Android returns them only to a caller that asks (`GET_PERMISSIONS`, `GET_SERVICES`, `GET_RECEIVERS`, `MATCH_DISABLED_COMPONENTS`); the test shadow, renamed `PackageInfoOnRequest`, returns each only when asked, as Android does, and leaves out disabled components unless asked for them. Every package is decided as of the time the check started, and the result names the rule set's revision ("Project rules: revision N"). A picked APK whose signature verified is decided again as the release it declares: its name, exact current signers and version code; one that is unsigned or broken, or declares no valid name or no version, stays a file. The notice before the first check now names the signing certificates, the permissions the app requests and the services and receivers it declares, and its version rose to 2, so a user who accepted the first notice is asked again. Issue 09.3 had started reading signers without the notice saying so.

Gate at 1bfe0a6, from scratch (`--rerun-tasks`) with JDK 21:
- `python3 tools/verify.py`: 91 Python tests (10 skipped without python-tuf), and 992 Java engine checks in 98 tests. 10.4 had 941 checks in 91 tests; `PackageRulesTest`'s 7 tests add the rest.
- `python3 tools/check_rules.py rules/rules.json`: `ats-rules-v1` revision 1, 0 rules.
- `python3 tools/make_test_apks.py --check`: the 3 test APK templates match aapt2's output.
- `./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed, with all 181 tasks executed:
  - The app ran 223 JVM tests in each channel, and `:update` ran 13, with no failures. 10.4's 214 app tests gain 9: `InstalledRulesTest` 4, `PickedFileTest` 2, and one each in `InventoryTextTest`, `ReportTextTest` and `InventoryConsentTest`.
  - Lint: 0 errors, with 8 warnings in the base channel and 7 in the inventory channel, as at checkpoint 8.
- `zipalign -c -P 16 4` accepted both channels' APKs and both test APKs.
- Planted bugs: 40, one at a time, 17 in `PackageScan`, `PackageSnapshot` and `ManifestSignal` and 23 in `InstalledArtifactSource`, `InventoryScan`, `InventoryText`, `PickedFile`, `InventoryConsent`, `InventoryViewModel` and the strings. Each was caught; one, a snapshot that kept the caller's set of permissions, only after `testASnapshotKeepsItsOwnCopyOfTheManifest` was added (Verification).

Artifacts at 1bfe0a6 (two clean builds, JDK 21, identical):
- Base debug APK `app/build/outputs/apk/base/debug/app-base-debug.apk`: SHA-256 `1e55e6dca871bff8df3dcd8c5e628dbc375d75e9cb6e8e8b3e7047087316994f`, 16,189,951 bytes. That is 112,068 bytes more than checkpoint 8's. No dependency changed; issue 10's engine and app classes, strings and the bundled rule set make the difference.
- Inventory debug APK `app/build/outputs/apk/inventory/debug/app-inventory-debug.apk`: SHA-256 `311b3650f586361e534f55f3468d26e473fc13c041061904e1d064030a4ddfac`, 16,189,991 bytes.
- Test APKs, byte-identical to 972c76e's: base `8ea801ac3dc83990df1b5186a989168c32231b997752098bfba884234c85736f` (949,714 bytes), inventory `e6521e34a46f38b1efb5763cba0875d428cda38ac57d9f9b1814571857576528` (949,618 bytes).

Commands:
```bash
python3 tools/verify.py
python3 tools/check_rules.py rules/rules.json
./gradlew :engine:check
./gradlew :app:testBaseDebugUnitTest --tests '*InstalledRulesTest' --tests '*InventoryTextTest' --tests '*ReportTextTest' --tests '*InventoryDisclosureTest' --tests '*InventoryConsentTest' --tests '*PickedFileTest' --tests '*SplitInventoryTest' --tests '*InstalledSignersTest' --tests '*InventoryControllerTest'
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
./gradlew --rerun-tasks :app:assembleDebug :app:assembleDebugAndroidTest
```

**Decisions**
- **One table; rules supply evidence.** Every verdict comes from `EvidencePolicy`. A rule has no severity and cannot set a verdict: it is an observation with a kind, a category, a source and an independence group. Only an exact file or a release, labelled malware or surveillance-associated and promoted by a reviewer outside the source's group, reaches high confidence, and only without a disagreement.
- **Two readers of one format.** The engine's `RuleSet` and `tools/check_rules.py` read `ats-rules-v1` independently, and shared vectors hold them to the same summaries and refusal messages, so the host and CI refuse what the phone refuses.
- **Rules not checked are not a clean result.** A rule set that cannot be read stops a file's scan or a check of installed apps with no verdict (`DATABASE_UNAVAILABLE`), and the messages now say that the indicator data or the project's rules could not be read.
- **The release Android verified.** An installed app's base APK is the release named by the signers Android verified at installation (`SigningInfo`), not by reading the APK's signature again, and only for verified signers and a package name Android accepts. A split is a file, so a package's release, permissions and manifest count once.
- **Declared, not enabled.** A disabled service or receiver counts: an app can enable its own components at any time without asking.
- **Requested, not granted.** A permission rule matches a permission the app requests in its manifest. Whether the user granted it can change at any moment without an update, and it is not read.
- **Smaller replies.** Services and receivers are asked for in calls of their own, so that one reply never carries every component of a large package; a reply Android cannot deliver makes that package "not checked", never a clean result.
- **One time per check.** Every package is decided as of the time the check started, so a rule that expires during a check applies to all of it.
- **A picked APK's release.** It is decided as its release only with a verified signature, a valid package name and a version code, which that signature covers. Its permissions and components are not read yet.
- **Consent again.** The notice must say what a check reads. It now names the signing certificates, the permissions and the declared services and receivers, and raising its version asks users who accepted the first notice again.

**Blockers**
- **Device runs.** `InstalledRulesTest` runs on the JVM only. On a device, a check of installed apps must now name the project rules' revision, and a phone that accepted the first notice must show the current one. No device or emulator with KVM is available here.
- **Large packages.** Whether Android delivers the services and receivers of the largest packages, such as Google Play services and Samsung's system apps, needs the S26 (issue 13).
- **Android 9 to 12.** The pre-Android 13 branch now also asks for permissions, services and receivers; only the Android 13+ branch runs on the JVM.
- **No reviewed rules.** The shipped rule set is empty. Admitting rules needs reviewed, redistributable evidence and is the maintainer's decision.
- **A picked APK's permissions and components.** Not read yet. apksig's binary manifest reader, which already gives the name and version, could read them within the same bounds.
- **CI.** Still unobserved on GitHub Actions.

### 2026-12-08 · Issue 11, checkpoint 10

**Issue 11: archives, folders and review actions (done on the host; device runs blocked)**

| Step | Failing test first | Result |
|---|---|---|
| 11.1a bounded archive reader (dc8e1ad) | `ArchiveBudgetTest` against a stub: 33 of 132 engine tests failed. | `ArchiveReader`, in the engine, lists a ZIP or APK within the plan's limits, names a reason for every member it does not read, and reports, never resolves, every way another reader could see something else. 85 planted bugs were each caught. |
| 11.1b members decided as files (7ddd997) | `ArchiveScanTest` against a stub: 11 of its 12 tests failed; the twelfth, an archive with nothing decided, held for the stub's empty report. | Each member read whole is decided as a file against the same database and rules as a picked file. A finding in a member is kept with partial coverage, and "no known match" needs every member decided and nothing about the archive ambiguous. 35 planted bugs were each caught. |
| 11.1c files inside a picked file (8244b33) | 32 new app tests and 2 extended ones against stubs: 30 failed. | A picked file that starts like a ZIP, an APK included, has its members listed from the private copy that was hashed, decided against the file's own generation and shown under its result, with control, formatting and invisible characters as code points. 68 planted bugs were each caught. |
| 11.2a folder report (54e689a) | `FolderReportTest` against stubs: all 13 tests failed. | `FolderReport`, in the engine, combines what a folder scan found as `ArchiveReport` combines members, against one generation. 50 planted bugs were each caught. |
| 11.2b folder scan (1c5d932) | 54 tests in five classes against stubs: all failed. | "Scan a folder" checks every document in a folder the user chooses, the files inside its archives included, within 16 levels, 2,000 entries and 10 minutes, and keeps no access afterwards. Of 164 planted bugs, all but one were caught on the host. The exception, a stop that does not cancel a slow provider's read, needs the device (issue 13). |
| 11.3 details, App Info and report preview (d186cf5) | 40 tests in six classes against stubs: 37 failed. | See below. 82 planted bugs were each caught. |

**11.3 in detail.** The main screen shows "File details", "Folder details" and "App check details" while that result is held in memory: a picked file with a verdict, a folder scan finished since the app started, or a check of installed apps. A file that was not read whole has no verdict and no details. The button hands that one result to the app's memory (`ThreatScannerApp.details`) and opens `DetailsActivity`, which is not exported. That screen keeps the result it shows. It hands the result back to the app whenever it returns to the front, so the report screen above it always reads that result. When it closes, it releases the result unless a newer details screen has replaced it. Once Android has ended the process, the screen says that the details were not kept and offers nothing.

The details list every finding, the most serious first, and every name in every group. The main screen stops at 10 findings and 5 names per group. Below them, "What you can do" says:
- the app only reads, and what to do is the user's decision;
- a finding's evidence and source should be reviewed before acting, and a result that needs review is not a confirmed finding;
- App Info shows an app's permissions and lets the user uninstall it;
- a report can be previewed and shared only if the user chooses.

"Open App Info" lists the apps with a finding, then those not checked whole. It starts `Settings.ACTION_APPLICATION_DETAILS_SETTINGS` with a `package:` URI and no extras. A phone without that screen shows a message instead.

"Report a false positive" lists the findings that need review or are high-confidence; the self-test marker is never offered. It opens `ReportActivity`, which is not exported and whose intent holds only the finding's place in the list. The preview shows:
- the scanner's version and the result;
- what was checked: a picked file, a file inside one, a file in a chosen folder, a file inside one of those, or an installed app's APK;
- the finding's SHA-256 and size, and its evidence and notes as the screen shows them;
- the data's generation, source, revision and date, and the rules' revision;
- for an archive, a folder or an app's APKs, how much was checked, as counts by reason.

A switch, off by default, adds the finding's own path, or the app's package and APK. The report never names another file, folder or app. "Share" opens Android's share sheet with `text/plain` and only the text shown, and the switch is the screen's only saved state.

Supporting changes: `ReportText`, `ArchiveText` and `FolderText` render in full on request, and `ArchiveText` and `FolderText` give a scan's coverage as counts by reason. `InventoryText` names an APK for the report as on screen. The three screens share one inset handler for the system bars.

Gate at d186cf5, from scratch (`--rerun-tasks`) with JDK 21:
- `python3 tools/verify.py`: 91 Python tests (10 skipped without python-tuf), and 11,733 Java engine checks in 160 tests, as at 1c5d932; the engine did not change.
- `python3 tools/check_rules.py rules/rules.json`: `ats-rules-v1` revision 1, 0 rules.
- `python3 tools/make_test_apks.py --check`: the 3 test APK templates match aapt2's output.
- `./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed, with all 181 tasks executed:
  - The app ran 365 JVM tests in 49 classes in each channel, and `:update` ran 13, with no failures. 1c5d932's 323 app tests gain 42: `DetailsTextTest` 13, `DetailsActivityTest` 9, `FalsePositiveReportTest` 8, `MainActivityDetailsTest` 6, `ReportActivityTest` 5 and `ReviewActionTest` 1.
  - `MergedManifestPermissionsTest` passed in each channel with the two new activities, neither exported.
  - Lint: 0 errors, with 8 warnings in the base channel and 7 in the inventory channel, the same warnings as at checkpoint 9.
- `zipalign -c -P 16 4` accepted both channels' APKs and both test APKs.
- Test first: the 40 tests then written were run against stubs, and 37 failed. Three held because the stubs offered nothing: `noDetailsBeforeAResult`, `aFileThatWasNotReadHasNoDetails` and `noActionWithoutSomethingToActOn`. Planted bugs fail each of them. After the code, all 40 passed.
- Planted bugs: 82, one at a time: `Details` 15, `FalsePositiveReport` 13, `DetailsActivity` 12, `ReportActivity` 10, `DetailsText` 9, `FolderText` 8, `ArchiveText` 7, `MainActivity` 6, and `ReportText` and `InventoryText` 1 each. Each was caught. One, a report that counts only one file per reason, survived until `eachReasonCountsEverythingItCovers` was added. `closingAScreenBelowLeavesTheResultInFront` was also written after its code (Verification).

Artifacts at d186cf5 (two clean builds, JDK 21, identical):
- Base debug APK `app/build/outputs/apk/base/debug/app-base-debug.apk`: SHA-256 `f52527e139acd70731f2c0bf3307003c80f85daca79d994322ee83a41622fb2f`, 16,513,473 bytes, 85,320 bytes more than 1c5d932's. No dependency changed.
- Inventory debug APK `app/build/outputs/apk/inventory/debug/app-inventory-debug.apk`: SHA-256 `542233aca0e0827a4e9fb32f1f009eae177c10e8d1a2be5ac593cc1628e24cc3`, 16,513,513 bytes.
- Test APKs: base `d813c68ac1f7474a24c0f63dd39168076a5158ecba415219534e4c2215123249` (951,210 bytes), inventory `4dbe2e27848936786b1d2f7870582c29261bcb45ee42be56c4b96548db2c97b4` (951,106 bytes). They differ from 1c5d932's, although no instrumented test changed.

Commands:
```bash
python3 tools/verify.py
python3 tools/check_rules.py rules/rules.json
python3 tools/make_test_apks.py --check
./gradlew :app:testBaseDebugUnitTest --tests '*DetailsTextTest' --tests '*FalsePositiveReportTest' --tests '*ReviewActionTest' --tests '*DetailsActivityTest' --tests '*ReportActivityTest' --tests '*MainActivityDetailsTest'
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
./gradlew --rerun-tasks :app:assembleDebug :app:assembleDebugAndroidTest
```

**Decisions**
- **Bounded, and said.** Archives and folders are read within fixed limits. Each thing not read keeps a reason, and anything ambiguous is reported, never resolved (11.1, 11.2).
- **Memory only.** Details name files and apps. The result reaches the details screen only through the app's memory, never saved state, an intent or a file, and is gone once Android ends the process.
- **The screen in front holds its result.** Each details screen hands its own result back to the app when it returns to the front. One that closes releases only its own.
- **Counts, not names.** A report counts what was not checked by reason. It never names another file, folder or app. Names are off by default and then cover only the finding.
- **What is shown is what is shared.** "Share" passes the preview's text and nothing else: no file, URI or grant. The app sends nothing itself.
- **Android's own App Info.** The scanner opens Android's App Info screen for the app the user picks and does nothing there. Removing the app or changing its permissions stays the user's decision. Starting that screen needs no package visibility.

**Blockers**
- **Device runs.** Steps 8 and 9 of the resume point need a phone. No device or emulator with KVM is available here.
- **A report on the phone.** No harmless fixture gives a finding that can be reported. The device test needs a debug-only rule for a generated, harmless file (issue 13).
- **Where reports go.** The app has no reporting address. Choosing one, with its privacy terms, is the maintainer's decision.
- **Recents and screenshots.** Open item 1 of `docs/Security_and_Compliance.md` now also covers the details and report screens, which can show every name a result holds. It is a product decision.
- **A stop during a provider's open** (from 11.2): issue 13.
- **CI.** Still unobserved on GitHub Actions.

### 2026-12-08 · Issue 12, checkpoint 11

**Issue 12: measuring accuracy (tooling done on the host; no corpus, so no accuracy claim)**

| Step | Failing test first | Result |
|---|---|---|
| 12a plan | None: a plan. | "Refined in 12." in `docs/Execution_Plan.md`, checked against `docs/Detection_and_Accuracy.md`. |
| 12.1–12.3 evaluation tooling (e531392) | `tests/test_evaluation.py`, 27 tests against stubs: all 27 failed (1 failure, 26 errors). | See below. 84 planted bugs were each caught. |

**12 in detail.** `tools/evaluate.py` keeps `rate()` and `evaluate()` byte for byte, so v1 rows and the shipped example score as before. It adds:
- **Rows.** Optional columns `cohort` (`dev` or `test`, by default `test`), `category` (`malware`, `surveillance` or `pua`, for malicious units only), `finding_category` (for `high` and `review` only), `cluster` (by default the unit itself), `sha256`, `first_seen` and `exclusion` (`conflict`, `inaccessible`, `out-of-scope` or `test-marker`), in any order, and truth `unknown`. Unknown truth and exclusions are counted for each cohort and kept out of every metric.
- **The leakage audit, before any metric.** It refuses a unit ID or a digest given twice ("identical binaries must be one row"), a cluster with units in both cohorts and, with a freeze manifest, a development unit first seen after the cutoff or a test unit first seen on or before it. With the feed, every scored row needs a digest.
- **The feed.** `--feed` reads the frozen generation's digest lists. The report counts the test units found in them, by truth, and splits the test cohort into `known` (its digest is in the feed), `unseen-hash` (a new digest in a cluster with a known one) and `unseen-family`.
- **Intervals.** Every rate keeps its Wilson interval and gains a 95% percentile interval from a bootstrap that draws whole clusters, 2,000 times by default, from a generator seeded for each cohort. Draws whose denominator is empty are counted. Each cohort also gives results by truth category, review counts for each finding category, its prevalence and the precision expected at deployment prevalences of 0.1% and 1%, or at those given.
- **Gates**, on the test cohort, as declared in `docs/Detection_and_Accuracy.md`: precision's lower bound at least 99%; the larger upper bound of the two false-alert rates at most 0.1%, with at least 4,000 completed benign units; sensitivity's lower bound at least 80%, with at least 500 malicious units; coverage at least 98% for the weaker class; review burden at most 2%. Each bound is the more conservative of the Wilson and bootstrap bounds. `release_gates_met` also needs a freeze manifest and the feed, and `not_met` names whatever is missing.
- **The report** (`ats-evaluation-report-v1`) holds counts, denominators, intervals, settings, the gates, the freeze manifest and the SHA-256 of each input file. It holds no unit ID, digest, cluster, date of a unit, file name or package. Before printing, the tool checks it against `evaluation/results-schema.json`, in which every object closes its keys, with a small checker that refuses any keyword it does not implement. Run again on the same inputs and seed, it is identical.
- **Bounded inputs.** Rows: 512 MiB, 2,000,000 rows, 256 characters a field and a strict header. Feed: 64 files, 10,000,000 digests, one lowercase SHA-256 per line. Freeze manifest: 64 KiB, no repeated key, no unknown key, and a real date and time. An error exits with status 2 and a message, without a traceback.
- `evaluation/dataset-card.md` is the card to fill in for each evaluation: the claim, the freeze, population and sources, labels and adjudication, cohorts and clusters, exclusions, the run, and the results with their limitations. It states that the repository holds no corpus.

Gate at e531392:
- `python3 tools/verify.py`: 122 Python tests (10 skipped without python-tuf), 31 more than at d186cf5, and 11,733 Java engine checks in 160 tests; the engine did not change.
- `python3 tools/check_rules.py rules/rules.json`: `ats-rules-v1` revision 1, 0 rules.
- `python3 tools/make_test_apks.py --check`: the 3 test APK templates match aapt2's output.
- Gradle was not run again: no Android, engine or build file changed, so d186cf5's APK digests stand for e531392.
- `python3 tools/evaluate.py fixtures/metrics-example.csv`: the five-row example scores (precision 1 of 1, sensitivity 1 of 2, coverage 4 of 5), and `not_met` lists all five gates, the feed and the freeze.
- A synthetic run, from a scratch directory: 4,500 generated rows (4,000 benign and 500 malicious, in 1,434 clusters), a 100-digest feed and a freeze manifest, with `--replicates 2000 --seed 0`. It took 1.05 seconds on 4 cores, and every gate passed, as the rows were built to. Run twice, the two reports were byte-identical (SHA-256 `d03adc85c44e7fed5a4960c8926096d1a0a5265f5b9226d1e892097a78714b78`). The report's only 64-hex values were the inputs' and the freeze's digests, and no unit ID, cluster, digest or date of a unit appeared in it.
- Test first: the 27 tests then written were run against stubs, and all 27 failed. After the code, all 27 passed on the first run. Four tests were written after the code, when planted bugs survived, and were not seen failing first: `test_coverage_is_judged_by_the_weaker_class`, `test_report_settings_are_bounded`, `test_with_independent_units_the_bootstrap_agrees_with_wilson` and `test_the_command_refuses_a_report_that_fails_the_schema`. Each catches the bugs it was written for.
- Planted bugs: 84 in `tools/evaluate.py`, one at a time, each run against `tests/test_evaluation.py` and the accuracy tests in `tests/test_reference.py`, with the file's digest checked afterwards. First run: 56 caught and 28 survived (Verification). The four new tests, and cases added to existing tests, caught 27 of the 28 on a rerun. The last, an enumeration not checked, survived because its test appended to `not_met`, which reached its item limit first; the test now replaces an entry. The final run of all 84 caught each.

Artifacts: none new. The APKs at e531392 are d186cf5's (checkpoint 10).

Commands:
```bash
python3 tools/verify.py
python3 tools/check_rules.py rules/rules.json
python3 tools/make_test_apks.py --check
python3 -m unittest tests.test_evaluation -v
python3 tools/evaluate.py fixtures/metrics-example.csv
python3 tools/evaluate.py ROWS.csv --feed FEED.sha256 --freeze FREEZE.json --replicates 2000 --seed 0
```

**Decisions**
- **Refuse, never repair.** A leak stops the evaluation with a message. Dropping or moving units quietly would leave a corpus that no longer matches its card.
- **The more conservative bound.** For precision, false alerts and sensitivity, a gate takes the weaker of the Wilson and cluster-bootstrap bounds. Correlated builds widen the bootstrap interval and so make the gate harder to pass.
- **Counts, not units.** The report is meant to be published, so it names no unit. The rows, which do, stay where the corpus license allows. The report records each input's SHA-256 instead, so a reviewer with the rows can rebuild it exactly.
- **A gate without its evidence has not passed.** An empty denominator, too few units, no freeze manifest or no feed each keep `release_gates_met` false.
- **The standard library only.** The tool and its schema checker need nothing outside Python's standard library, so an evaluation adds no dependency to verify. The checker refuses any keyword it does not implement, so a schema edit cannot quietly weaken it.
- **Synthetic rows only.** No sample is fetched, opened or run, here or in CI.

**Blockers**
- **An independent, licensed corpus.** No accuracy figure can be claimed until a partner evaluates one through the released engine path. Arranging it is the maintainer's decision (`docs/Execution_Plan.md`, section 10, item 7). Until then the release status stays beta.
- **Device runs** and checkpoint 10's other blockers are unchanged.
- **CI.** Still unobserved on GitHub Actions.

### 2026-12-08 · Issue 13.1, checkpoint 12

**Issue 13.1: a stop reaches the provider (done on the host; the S26 must confirm it)**

| Step | Failing test first | Result |
|---|---|---|
| 13a plan | None: a plan. | "Refined in 13." in `docs/Execution_Plan.md`, checked against `docs/Android_and_Release.md` and the AOSP sources it cites. The parts of issue 13 that need no phone come first. |
| 13.1 bounded open (1134900) | `DocumentOpenTest`, 7 tests against a stub that kept the resolver's open: 5 failed. | See below. 15 planted bugs were each caught. |

**13.1 in detail.** `DocumentReader`, which the picked-file scan and the folder scan share, opened a document with `ContentResolver.openFileDescriptor`. Android serves that as a typed open of `*/*`, which `ContentProvider` and `DocumentsProvider` answer without the caller's signal, so a stop closed the stream only once the provider had answered. Robolectric reproduced it: the provider was opened without the signal.
- **The open.** `DocumentOpener` acquires the provider's unstable client (`acquireUnstableContentProviderClient`) and opens with `ContentProviderClient.openFile(uri, "r", signal)`, which passes the read's signal to the provider and still checks the caller's grant there. The client is released when the stream closes, so the provider stays bound while it serves the bytes.
- **The bound.** The open runs on the app's pool for opens: at most 4 daemon threads, none queued, idle ones ending after 30 seconds. The reader waits for the open and looks at the signal every 50 ms. Once the signal is cancelled, it waits at most 2 seconds more (`DocumentOpener.GRACE_MS`), then reports the read as stopped and marks the open as given up. The open's thread closes a descriptor that arrives after that, and releases the client. With all 4 threads held by providers that never answer, a read fails at once as a read error, and its provider is not asked.
- **Reasons, unchanged.** A refused grant is "access denied", a missing document or no provider "unavailable", a stop "cancelled", and a provider that fails or dies "read error".
- **Not tested on the JVM.** The mapping of a provider's death (`RemoteException`) to a read error, because Robolectric's transport rethrows it as a runtime exception, which also gives a read error; the release of the client; and the 2-second default, which the tests replace with 300 ms.

Gate at 1134900, from scratch (`--rerun-tasks`) with JDK 21:
- `python3 tools/verify.py`: 122 Python tests (10 skipped without python-tuf) and 11,733 Java engine checks in 160 tests, as at e531392; the engine did not change.
- `python3 tools/check_rules.py rules/rules.json`: `ats-rules-v1` revision 1, 0 rules.
- `python3 tools/make_test_apks.py --check`: the 3 test APK templates match aapt2's output.
- `./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed, with all 181 tasks executed:
  - The app ran 372 JVM tests in 50 classes in each channel, d186cf5's 365 and `DocumentOpenTest`'s 7, and `:update` ran 13, with no failures.
  - Lint: 0 errors, with 8 warnings in the base channel and 7 in the inventory channel, as at checkpoint 10.
- `zipalign -c -P 16 4` accepted both channels' APKs and both test APKs.
- The first run of the gate stopped at compiling the instrumented tests: `DocumentScanTest` still built its reader from a `ContentResolver`. It now builds a `DocumentOpener` with a pool of its own, which it shuts down.
- Test first: the 7 tests were run against a stub that kept the resolver's open, and 5 failed. The provider was opened without the signal; a stop never reached it, so a provider that honoured the signal held the read until the test timed out, as did one that ignored it; a read with no free thread still read the document; and nothing refused a fifth open. Two held, because the resolver's open already did what they check: a descriptor that arrives during the grace period is closed, and a refusal keeps its reason. Planted bugs fail each of them. After the code, all 7 passed.
- Planted bugs: 15 in `DocumentOpener`, one at a time, against `DocumentOpenTest` and `FolderScanTest`, with the file's digest checked afterwards. Each was caught (Verification).

Artifacts at 1134900 (two clean builds, JDK 21, identical):
- Base debug APK `app/build/outputs/apk/base/debug/app-base-debug.apk`: SHA-256 `88b04ea17fd6791fdca3b05a4ba89d54ecf694383c10f5fa8ab8963c3309f8be`, 16,513,473 bytes, the same size as d186cf5's. The code grew, but the dex files are stored before the native libraries, and the padding that aligns the first library to 16 KiB took up the difference. No dependency changed.
- Inventory debug APK `app/build/outputs/apk/inventory/debug/app-inventory-debug.apk`: SHA-256 `02e1eef844291e2d3c014ad29e21efdd0aed9a9b9fe788ee179df74603a14341`, 16,513,513 bytes.
- Test APKs: base `9aace79574dba7aea8f0fbc5dde9d951daf085f47b9f4c8e3fd4967583b51133` (951,502 bytes), inventory `3dfcbd7a97fb47db8e2aa786b26800954577a2988991fe093c9709b1fcb7ac09` (951,406 bytes).

Commands:
```bash
python3 tools/verify.py
python3 tools/check_rules.py rules/rules.json
python3 tools/make_test_apks.py --check
./gradlew :app:testBaseDebugUnitTest --tests '*DocumentOpenTest' --tests '*FolderScanTest'
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
./gradlew --rerun-tasks :app:assembleDebug :app:assembleDebugAndroidTest
```

**Decisions**
- **The provider's own client.** Only `ContentProviderClient.openFile` with a signal passes the signal on. The resolver's open methods route a read through the typed open, which drops it. The provider checks the grant either way.
- **Stop waiting instead of interrupting.** A thread blocked in a call to another process cannot be interrupted, so the reader stops waiting for it. Two seconds after a stop is long enough for a provider that honours the signal to answer, and short enough to keep the stop prompt. The open's thread waits until the provider answers and then closes what it was given.
- **4 threads, none queued.** Providers that never answer can hold at most 4 threads. After that, each read fails at once as a read error instead of waiting behind them.
- **An unstable client.** If the provider's process dies, the app's process lives on, and the read is a read error.

**Blockers**
- **The S26.** A real documents provider must confirm that a stop reaches an open in progress, and step 8 that the folder scan ends within about 2 seconds of a stop. No device connection is available here. Checkpoint 10's other device blockers are unchanged.
- **CI.** Still unobserved on GitHub Actions.

### 2026-12-08 · Issues 13.2 and 13.5, checkpoint 13

**Issues 13.2 and 13.5: accessibility checks, and one command for a device run (done on the host; not run on a device)**

| Step | Failing test first | Result |
|---|---|---|
| 13.2 accessibility (213ef84) | `AccessibilityTest`, 8 states: 2 failed in the first run, 3 once the wide looks were added, all on the height of touch targets. | See below. The main screen's four selectable status lines are now at least 48 dp tall. 24 planted bugs were each caught. |
| 13.5 device command (213ef84) | `tests/test_device_check.py`, 26 tests against a stub: 25 failed. | See below. 42 planted bugs were each caught. |

**13.2 in detail.** Google's Accessibility Test Framework 4.1.1 runs in the JVM tests under Robolectric 4.18.1, with Robolectric's native graphics. Nothing of it ships.
- **The checks.** `AccessibilityChecks` runs every check in the framework's latest preset, 13 of them, on one window and fails on any error or warning. The contrast checks measure a capture of the window that the native graphics draw, placed where the window is on a capture the size of the screen. The checks skip whatever is off the screen, so the test screens are 4,000 dp tall, and a scrolling page taller than its window is reported as a problem of its own.
- **What is checked.** Eight states: the main screen as it opens, with a result, and with every element it can show at once, each status line with its shortest text; the notice before installed apps are checked; the details screen for a folder and for installed apps; the choice of app for App Info; and the report screen. Each in six looks: light and dark at 100% and 200% text on a screen 360 dp wide, and light and dark at 100% on one 900 dp wide, where short text fits on one line.
- **The checks of the checks.** `AccessibilityChecksTest` builds windows with one known problem each: text too pale, a button 24 dp tall, two buttons with the same label, an image button without a label, a page taller than its window, and pale text below a gap 600 dp tall. Each is found. A window with none of them passes, and so does dark text below the gap.
- **The finding.** The four status lines on the main screen are selectable, so that a result can be copied, and the framework counts selectable text as a touch target. With one line of text the file scan's, the folder scan's and the app check's were 23 dp tall, and 39 dp at 200% text; the update status was 43 dp on the wide screen. Each now has `minHeight` 48dp. No other problem was found in any state or look.
- **Not checked on the JVM.** What TalkBack reads and in which order, rotation, split-screen and the system bars. They are device steps (step 11).
- **Test libraries.** The framework asks for protobuf-javalite 3.19.1 and jsoup 1.15.1, for which OSV lists advisories: CVE-2022-3171, CVE-2022-3510 and CVE-2024-7254 in protobuf-javalite, all fixed in 3.25.5, and CVE-2022-36033, CVE-2026-71497 and CVE-2026-75140 in jsoup, all fixed in 1.23.2. Constraints in the test configuration take protobuf-javalite 3.25.9 and jsoup 1.24.1, and every test passed with them. An OSV query for the 130 modules on the JVM test classpath then found no advisories. None of these modules is in an APK: the gate gave the same four APK digests before and after the constraints.

**13.5 in detail.** `tools/device_check.py` runs on the host, with Python's standard library and ADB that the device's owner authorized.
- **Before installing.** It finds `adb` through `--adb`, `ANDROID_HOME`, `ANDROID_SDK_ROOT` or `PATH`. It refuses unless exactly one device is ready or `--serial` names one that is, and it names an unauthorized device as such. It reads five fields: `ro.product.model`, `ro.build.version.sdk`, `ro.product.cpu.abi`, `ro.boot.verifiedbootstate`, and the page size from `getconf PAGE_SIZE`. The SDK, ABI and page size must match strict patterns, and a device below SDK 28 is refused. Both APKs of the channel must be built.
- **The run.** `install -r` for the app and then for the test APK. An install counts only with exit status 0 and a "Success" line, because some versions of adb exit with 0 after a failure. Then `am instrument -r -w` twice: the suites, with `-e notClass` for the harness, and then the harness alone, with `-e class`, given `-e budgets s26` only when asked. `--suite` runs one of the two, and `--budgets` without the harness is refused. Each run has a timeout, 4 hours by default.
- **What it reads back.** The raw output, at most 32 MiB from each command, is parsed into each test's outcome (passed, failed, error, ignored, assumption failure, or incomplete when it never ended), its stack and the statuses it sent. A run is complete only when the runner sent its end code and every test it started had ended. A run passes when it completed with at least one test and none failed. A device field is cut at 64 characters, a test's name or a status key at 512, and a stack, a status value or a message at 8,192; a run keeps at most 2,000 tests and a test at most 200 statuses of 64 keys each. Control characters are shown as code points.
- **The record.** `ats-device-run-v1` JSON, written atomically under `build/device-check/` unless `--out` names a file. It holds the start and end times, the commit and whether tracked files had changed, the channel, suite and budgets, the five fields, each APK's role, path, SHA-256 and size, and each run. It holds no serial number. The exit status is 0 when every run passed, 1 when one did not and 2 when the tool refused, in which case it writes no record.
- **What it never does.** Uninstall, clear data or change a setting. A failed install stops the run and says that uninstalling, which deletes the app's data, is the device owner's decision. A test checks every call the fake `adb` receives, across passing, failing and crashing runs, a refused install and every option, against the list of reads, installs and instrumentation runs.

Gate at 213ef84, from scratch (`--rerun-tasks`) with JDK 21:
- `python3 tools/verify.py`: 151 Python tests (10 skipped without python-tuf), 1134900's 122 and `tests/test_device_check.py`'s 29, and 11,733 Java engine checks in 160 tests; the engine did not change.
- `python3 tools/check_rules.py rules/rules.json`: `ats-rules-v1` revision 1, 0 rules.
- `python3 tools/make_test_apks.py --check`: the 3 test APK templates match aapt2's output.
- `./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed, with all 181 tasks executed:
  - The app ran 388 JVM tests in 52 classes in each channel, 1134900's 372 and the 16 accessibility tests, and `:update` ran 13, with no failures.
  - Lint: 0 errors, with 8 warnings in the base channel and 7 in the inventory channel, as before.
- `zipalign -c -P 16 4` accepted both channels' APKs and both test APKs.
- The gate ran twice, before and after the constraints on the test libraries, with the same results and the same four APK digests.
- Test first, 13.2: the 8 state tests were written before any layout change. In the first run, with the four 360 dp looks, 2 failed: the file scan's status line was 23 dp tall, or 39 dp at 200% text. Adding the two wide looks made it 3, with the app check's status line 23 dp tall on a wide screen. Giving each status line its shortest text in the state with every element shown found the folder scan's line at 23 dp and the update status at 43 dp. After the four 48 dp minimums, all 16 tests passed. Written after the checks, and seen failing only against planted bugs: `aPageTallerThanItsWindowIsFound`, and the two tests with text below a 600 dp gap, added when planted bug 23 survived.
- Test first, 13.5: 26 tests were run against a stub, and 25 failed. The one that passed compared two parses of the same output, which a stub passes trivially; it now also checks each test's outcome. After the tool, all 26 passed. Written after the tool, and seen failing only against planted bugs: a run that does not finish in time, an install that fails with exit status 0, and a checkout with changed files.
- Planted bugs: 24 for 13.2 and 42 for 13.5, one at a time, each caught in its final run (Verification).

Artifacts at 213ef84 (two clean builds, JDK 21, identical):
- Base debug APK `app/build/outputs/apk/base/debug/app-base-debug.apk`: SHA-256 `84e600e8e4cbf40b9475a65b933bfb5281407d65b51547d65b90449daff94ac6`, 16,513,465 bytes. The main screen's layout is the only change in the app.
- Inventory debug APK `app/build/outputs/apk/inventory/debug/app-inventory-debug.apk`: SHA-256 `131aba26d175d11e5e848408f8dc12a81de66cdffbb92e1c63451a5fd88bed4f`, 16,513,505 bytes.
- Test APKs: base `9aace79574dba7aea8f0fbc5dde9d951daf085f47b9f4c8e3fd4967583b51133` (951,502 bytes), inventory `3dfcbd7a97fb47db8e2aa786b26800954577a2988991fe093c9709b1fcb7ac09` (951,406 bytes), as at 1134900: no instrumented test changed.

Commands:
```bash
python3 tools/verify.py
python3 tools/check_rules.py rules/rules.json
python3 tools/make_test_apks.py --check
python3 -m unittest tests.test_device_check
./gradlew :app:testBaseDebugUnitTest --tests '*a11y*'
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
./gradlew --rerun-tasks :app:assembleDebug :app:assembleDebugAndroidTest
```

**Decisions**
- **Checked on the JVM, on pixels.** The framework's checks run with every build, without a device. Contrast is measured on what Robolectric's native graphics draw, not on declared colours, so a theme or a background counts as it would on the screen.
- **Warnings fail too.** A duplicate label or a contrast near the limit fails as an error does. Each finding is fixed or recorded with its reason; none was left.
- **Selectable status text stays selectable.** A result can be copied, so its line is a touch target and needs 48 dp. The minimum costs some space when a line is short and nothing when it is long.
- **Test libraries constrained now.** The fixed releases of protobuf-javalite and jsoup work for the framework's use, they stay out of every APK, and the dependency locking of issue 14 will pin them.
- **The device tool installs and runs, nothing more.** Whatever removes data or changes the device, uninstalling, clearing data or changing a setting, stays with the device's owner. The record holds no serial number, so it can be shared.
- **Refuse rather than guess.** Two devices without `--serial`, an unauthorized device, a malformed field or a missing APK stops the tool before it installs anything, and a refusal writes no record.

**Blockers**
- **The S26.** The suites, the harness, TalkBack, rotation and split-screen need the phone (steps 10 and 11). No device connection is available here, and the DroidBridge connector of the legacy S23 still answered 503 on 2026-12-08. Checkpoint 12's other device blockers are unchanged.
- **CI.** Still unobserved on GitHub Actions.

### 2026-12-19 · Issue 13.3, checkpoint 14

**Issue 13.3: the performance harness, 0e50d58 (done on the host; not run on a device)**

| Step | Failing test first | Result |
|---|---|---|
| Data and statistics | `BenignDataTest` and `PerformanceStatsTest`, 20 tests: they did not compile before the code. Against stubs, 19 failed, and the twentieth once the stub gave no data. | `BenignData` makes the harmless data; `PerformanceStats` and `Budgets` compute and judge the numbers. |
| Served files | `FixtureProviderTest`, 3 tests against the unchanged provider: 3 failed. | The debug fixture provider serves a file as its own descriptor or through a pipe, and counts its opens. |
| The harness | `ScanHarnessTest`, 16 tests against a stub: 16 failed. `AppTargetTest` against a stub target: failed. The test of the cached share did not compile before the code. | `ScanHarness` measures, and `AppTarget` scans with the app's own reader. |
| The instrumented test | None on the host: it runs only on a device or an emulator. | `ScanPerformanceTest`, which `tools/device_check.py --suite harness` runs. It compiles for both channels. Of 75 planted bugs, 74 were caught and one is equivalent; see below. |

**13.3 in detail.** The harness is Kotlin shared by the debug build's JVM tests and the instrumented tests (`app/src/sharedTest`). It reads through the debug-only fixture provider, so release builds leave it out, and the app gains nothing from it.
- **The data.** `BenignData` (`ats-benign-v1`) opens with a 64-byte line that names it, so it is neither a ZIP nor the self-test marker. Then each 8 bytes are a SplitMix64 word, little-endian, so each byte depends only on its offset and each size is the start of every larger one. The SHA-256 of 1, 32 and 256 MiB are fixed in the code, and a test checks them against a separate implementation.
- **The sources.** The fixture provider hands over the file's own read-only descriptor, as a provider of local files does, or streams the same file through a reliable pipe in 64 KiB chunks, as a provider that fetches or converts its documents does. It counts each file's opens, so the harness can tell when a scan has reached its data. Before measuring, the test checks that the local descriptor has the file's size and the pipe has none.
- **A run.** A first scan, which also opens the evidence database and reads the rules; then five warm runs of each size from each source; then five stops of 256 MiB from each source. Each scan goes through the app's own reader, lookup, rules and staging with the screen's deadline, on a thread of its own, and is timed there. Each run records the share of its file in the page cache as it started, by `mincore` over a mapping of the file that is never read.
- **No cold runs.** An app cannot drop the page cache on a stock device: Android's API has no `posix_fadvise` or `O_DIRECT`, and `drop_caches` needs root. Each run says how much of its file was cached instead. The first scan is the first in its process only when the harness runs alone, as `tools/device_check.py` runs it.
- **Memory.** `Debug.getPss` every 50 ms and once at the end. A run's extra PSS is the peak less the PSS just before the run, after a garbage collection, and never less than nothing.
- **What counts.** A run that is not a complete scan of the data, with its digest, every byte, no known match and no APK or archive check, or that passes the screen's 120-second timeout, which the harness then stops, measures nothing and fails the test whatever the budgets. So does a stop whose scan ended by itself, failed, never opened its data or did not end within 30 seconds of the stop.
- **Stops.** 20 ms after the scan opens its data, the scan's job is cancelled, as the screen's stop does, and the time until the reader returns is rounded up to the millisecond.
- **Budgets.** Only with `-e budgets s26`: at least 20 MiB/s P50 for the local warm runs at 256 MiB, under 64 MiB of extra PSS in every run, the first included, and under 1 second for every stop. A budget with nothing measured is not met.
- **The record.** Instrumentation statuses: first the model, SDK, page size, thermal status, battery level and charging state, the app's version, the data's generation, the sizes, the budgets and what each term means. Then one for each series, with its times, throughput, P50, P95, minimum, maximum, extra PSS and cached share, and for the first scan the database's source, revision, generation and count and the rules' revision. Then one for each source's stops, and at the end the thermal status, battery level and charging state again, the number of problems and whether the budgets were met. `tools/device_check.py` keeps them with the commit and the APK digests.
- **Space.** The data needs 289 MiB, and 768 MiB more must stay free, as `ApkStaging` keeps. Short of that, a run with budgets fails and one without is skipped. The data is deleted when the run ends, whether it passed or not.
- **Not checked on the JVM.** The pipe source, because Robolectric stands a temporary file in for a pipe; `mincore`, `Debug.getPss` and the thermal and battery readings; and the instrumented test itself.

Gate at 0e50d58, from scratch (`--rerun-tasks`) with JDK 21, on 2026-12-19. The same gate had run on 2026-12-08 on the same files, before they were committed, with the same test results and the same four APK digests, and one lint warning fewer in each channel (below):
- `python3 tools/verify.py`: 151 Python tests (10 skipped without python-tuf) and 11,733 Java engine checks in 160 tests, as at 213ef84; neither the engine nor the Python tools changed.
- `python3 tools/check_rules.py rules/rules.json`: `ats-rules-v1` revision 1, 0 rules.
- `python3 tools/make_test_apks.py --check`: the 3 test APK templates match aapt2's output.
- `./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed, with all 181 tasks executed:
  - The app ran 433 JVM tests in 57 classes in each channel, 213ef84's 388 and the harness's 45 (`ScanHarnessTest` 19, `PerformanceStatsTest` 11, `BenignDataTest` 9, `FixtureProviderTest` 5 and `AppTargetTest` 1), and `:update` ran 13, with no failures.
  - Lint: 0 errors, with 9 warnings in the base channel and 8 in the inventory channel. The one more in each than at checkpoint 13 is `GradleDependency` for `androidx.activity:activity-ktx` 1.13.0: lint looks versions up online, and Google's Maven repository dated 1.13.1 2026-12-18. On 2026-12-08 the same files gave 8 and 7. Dependency updates stay with issue 14, as before.
- `zipalign -c -P 16 4` accepted both channels' APKs and both test APKs.
- Test first: the tests of the data and the statistics did not compile before the code. Against stubs, 19 of 20 failed; `itIsNeitherAZipNorTheSelfTestMarker` passed, because the stub's zeros are neither, and failed once the stub gave no data. The 3 tests of `FixtureProviderTest` failed against the unchanged provider, the 16 of `ScanHarnessTest` against a stub harness, and `AppTargetTest` against a stub target. The test of the cached share did not compile until the target had `cachedBytes`. After the code, all passed.
- Written after the code, and seen failing only against planted bugs: `aDirectDescriptorIsTheFileItselfAndNotACopy`, `aCancelledOpenOfAServedFileIsRefused`, `aScanStoppedBeforeItOpensItsDataIsAProblemAndNotATime`, `aStopOfAScanThatFailsIsAProblem` and `theBaselineIsThePssAfterTheTargetSettles`, and the added checks in `aRunListsEveryProblemWhateverTheBudgets` and `theBudgetsTakeTheLargestLocalSizeAndEveryRunAndStop`.
- Planted bugs: 75, one at a time. 74 were caught in their final run, and one is equivalent: a deadline of 1 ns, which only an APK's signature check or an archive's listing reads, and the harness's data is neither (Verification).

Artifacts at 0e50d58 (two clean builds, JDK 21, identical):
- Base debug APK `app/build/outputs/apk/base/debug/app-base-debug.apk`: SHA-256 `281341b75518443b8eceb35320d0bb99001d1237a538ba8cd5f1f0297c534ca9`, 16,513,465 bytes. The debug fixture provider is the only source change in it, and release builds have no fixture provider. Its size is as at 213ef84, with another digest: the padding that zipalign puts before the native libraries, to align them to 16 KiB, took up the difference.
- Inventory debug APK `app/build/outputs/apk/inventory/debug/app-inventory-debug.apk`: SHA-256 `3c5bf52a7a0a1776273ff9b4177dc2c106123db9099d135a0090421885d72ee6`, 16,513,505 bytes.
- Test APKs, which now hold the harness and `ScanPerformanceTest`: base `7446b44d2726f57b55362c3d2a24286d119b09cca82413469a0c18adbb3072c3` (1,032,750 bytes), inventory `4ada87352118fbb3231a50fae1022a6ff715d753ab03bb49dd8623d47cdfd5ee` (1,032,654 bytes).

Commands:
```bash
python3 tools/verify.py
python3 tools/check_rules.py rules/rules.json
python3 tools/make_test_apks.py --check
./gradlew :app:testBaseDebugUnitTest --tests 'com.zfkirke0109.threatscanner.performance.*' --tests '*FixtureProviderTest'
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
./gradlew --rerun-tasks :app:assembleDebug :app:assembleDebugAndroidTest
```

**Decisions**
- **Every run is warm, and says how warm.** Dropping the page cache needs root, which the owner's phone does not have and should not get for this. The cached share of each run's file is measured instead, without reading it. A test-only native library that calls `posix_fadvise` after the file is written, or an emulator image with `adb root`, could give cold runs; either is the maintainer's choice.
- **One first scan per run of the harness.** A scan is first in its process once. Five first scans of each size would need five processes for each, which `tools/device_check.py` does not start.
- **The app's own reader.** The harness scans as the screen does, with the same reader, lookup, rules, staging and deadline, so it measures what a user waits for, not a loop written for it.
- **Budgets only when asked.** An emulator, or a phone that is hot or on battery, records numbers and claims nothing. A run with budgets that measured nothing fails.
- **Numbers that were measured.** Percentiles are nearest-rank, so each is a time that a run took; stop times are rounded up, so a stop is never shown under a budget it missed.

**Blockers**
- **The S26.** The harness, and its budgets, need the phone (step 10). No device connection is available here, and the DroidBridge connector of the legacy S23 still answered 503 on 2026-12-19. Checkpoint 13's other device blockers are unchanged.
- **Cold runs.** They need root, or a test-only native library; see Decisions.
- **CI.** Still unobserved on GitHub Actions.

### 2026-12-23 · Issue 13.4, checkpoint 15

**Issue 13.4: the suites only a device can run, a6bfd53 (done on the host; not run on a device)**

| Step | Failing test first | Result |
|---|---|---|
| The manifest | `MergedManifestPermissionsTest`, which now expects the debug build's exported provider: it failed in each channel before the provider was declared. | The debug manifest declares `FixtureTreeProvider`, exported and guarded by `MANAGE_DOCUMENTS`, as Android requires of a documents provider. |
| The provider | `FixtureTreeProviderTest`: against a stub that was not declared, all 9 tests failed; once it was declared, 7 still failed. A tenth, that no copy of a document is left in the app's cache, failed against the first version. | `FixtureTreeProvider` serves a tree that a test builds in memory, read-only, and can hold a document at its open. |
| The folder scan on the JVM | `FixtureFolderScanTest`, 3 tests. They run the existing scan, so they passed at once; planted bugs showed that they can fail. | A whole scan of the fixture folder, and a stop during an open that ends on its signal and during one that ignores it. |
| The review screens on the JVM | `ReviewFixtureTest`, 2 tests, over the existing screens: likewise. | The details, App Info and report steps over results held in memory, a synthetic finding that needs review included, with no rule. |
| The host's guard | `test_fixture_provider_is_debug_only_and_private` failed in the first gate, because it allowed one provider; see below. | `test_fixture_providers_are_debug_only_and_guarded` compares both providers' declarations whole. |
| The instrumented tests | None on the host: they run only on a device or an emulator. | `FolderScanOnDeviceTest`, 3 tests, and `ReviewScreensTest`, 2 tests. They compile for both channels. |

**13.4 in detail.** All of it is test code or in the debug source set.
- **The provider.** `FixtureTreeProvider` serves folders and documents that a test adds in the app's own process. Android's `DocumentsProvider` refuses to start unless it is exported, grants URI permissions and requires `MANAGE_DOCUMENTS` to read and to write. Only the system's documents UI holds that permission; the app reaches the provider because it is the app's own. It declares no `DOCUMENTS_PROVIDER` intent filter and has no roots, so no picker lists it. A tree reaches the folder it names and everything below it, and Android refuses any other document. Each open is read-only and gets a copy of the bytes in the app's cache, deleted as soon as its descriptor is open. A test can hold a document at its open until it releases it or the open's signal is cancelled, or have it ignore the signal, as a slow provider might.
- **The fixture folder.** `FolderFixture` (`app/src/sharedTest`) builds `bundle.zip`, with the self-test marker and an ordinary file inside, `ordinary.txt`, `self-test.txt` (the marker) and `sub/notes.txt`. A whole scan must check all 4 documents and both files in the ZIP and lead with the marker. A stop while the open of `self-test.txt` is held must keep the two documents decided before it, pass over that one and the one after it as stopped, and be partial.
- **Stops.** During an open that ends on its signal, a stop must end the scan within 2 seconds, and the provider must see the signal cancelled. During one that ignores its signal, it must end the scan within the 2-second grace period and 2 seconds more, while the open is still held. On the JVM the stop goes through the scan's job. On a device it goes through the main screen's stop button, timed on the main thread from the tap until the screen's state says that the scan ended.
- **The review fixtures.** `ReviewFixture` holds two results in memory: a folder scan with `flagged.txt`, which needs review because of a synthetic exact-hash record, the self-test marker and an ordinary file; and a check of two installed apps, one that needs review and one not checked whole because it changed. No rule is read.
- **What the review tests check.** The details screen shows what `DetailsText` words. The report's preview names no file until names are turned on, then only `flagged.txt`. "Share" asks for Android's share sheet with exactly the preview's text and nothing else. "Open App Info" asks for Android's own screen for the app picked, with no extras. The details screen keeps its result when it is recreated, as turning the phone does, and releases it when it closes.
- **On a device.** `ReviewScreensTest` chooses in the screens' dialog with key presses, as a user with a keyboard would, so the phone leaves touch mode until it is next touched. An activity monitor records the requests for App Info and the share sheet and stops both, so a run opens no other app. It does not change the phone's rotation setting.
- **Release builds have neither fixture provider.** The merged release manifests of both channels (`:app:processBaseReleaseMainManifest` and `:app:processInventoryReleaseMainManifest`) name neither, export the same four components as before and are not debuggable. That was one inspection, not a test: this version of the Android Gradle plugin makes no unit tests of a release build, so `MergedManifestPermissionsTest` reads the debug builds only. Issue 14 adds a check of the release manifests.

**Found on the way**
- **A fault in the instrumented test.** Neither instrumented test can run here, so both were read line by line against the app's threading. `FolderScanOnDeviceTest` started its whole scan on the instrumentation thread, but the view model publishes its state with `LiveData.setValue`, which throws off the main thread: the test would have failed on every device. Robolectric runs tests on the main thread, so no JVM test could show it. The scan now starts on the main thread.
- **A guard that was not updated.** The first gate, on 2026-12-23, failed: host verification still allowed the debug build one provider, private. The commit had not been pushed, so it was amended. The new guard compares both declarations whole, allows nothing else in the debug manifest, and fails if either provider is declared, or its class defined, outside the debug source set.

Gate at a6bfd53, from scratch (`--rerun-tasks`) with JDK 21, on 2026-12-23:
- `python3 tools/verify.py`: 151 Python tests (10 skipped without python-tuf) and 11,733 Java engine checks in 160 tests, as at 0e50d58; the engine did not change.
- `python3 tools/check_rules.py rules/rules.json`: `ats-rules-v1` revision 1, 0 rules.
- `python3 tools/make_test_apks.py --check`: the 3 test APK templates match aapt2's output.
- `./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed, with all 181 tasks executed:
  - The app ran 448 JVM tests in 60 classes in each channel, 0e50d58's 433 and 13.4's 15 (`FixtureTreeProviderTest` 10, `FixtureFolderScanTest` 3 and `ReviewFixtureTest` 2), and `:update` ran 13, with no failures.
  - Lint: 0 errors, with 9 warnings in the base channel and 8 in the inventory channel, as at 0e50d58.
- `zipalign -c -P 16 4` accepted both channels' APKs and both test APKs.
- Planted bugs: 31 in the provider, its declaration and the scan and screens it drives, one at a time, all caught in their first run; and 17 against the new host guard, all caught (Verification). The 3 in the declaration were planted again after `MergedManifestPermissionsTest` last changed, and were caught.

Artifacts at a6bfd53 (two clean builds, JDK 21, identical):
- Base debug APK `app/build/outputs/apk/base/debug/app-base-debug.apk`: SHA-256 `bc47761356594141b81c1783af4d7f2eda831d33e30f38b48d21655d99e85f55`, 16,529,945 bytes. The debug-only documents provider is the only change in it.
- Inventory debug APK `app/build/outputs/apk/inventory/debug/app-inventory-debug.apk`: SHA-256 `06fa8a35371c1136556a7177ff50453795d2629e8fac00ad888d3c033a20edbb`, 16,529,989 bytes.
- Test APKs, which now hold the two instrumented tests and their fixtures: base `f6b4299918131d4f523068345aeaf1ee6d119e77987f225f6fc48f20040a1ce1` (1,092,134 bytes), inventory `3894637651df059346b50a077e4a7f8a8ed159738c52e61efcb60f2ad4b296a2` (1,092,038 bytes).

Commands:
```bash
python3 tools/verify.py
python3 tools/check_rules.py rules/rules.json
python3 tools/make_test_apks.py --check
./gradlew :app:testBaseDebugUnitTest --tests '*FixtureTreeProviderTest' --tests '*MergedManifestPermissionsTest' --tests '*FixtureFolderScanTest' --tests '*ReviewFixtureTest'
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
./gradlew --rerun-tasks :app:assembleDebug :app:assembleDebugAndroidTest
./gradlew :app:processBaseReleaseMainManifest :app:processInventoryReleaseMainManifest
```

**Decisions**
- **Results in memory, not a debug-only rule.** Issue 11.3 had proposed a debug-only rule for a harmless file, so that the report screen could be reached on the phone. A rule set that only debug builds read would be a second rule path, which a release must never take. The review tests hand the screens a result instead.
- **An exported provider, in debug builds only.** Android accepts no other kind of documents provider. `MANAGE_DOCUMENTS` keeps other apps out, no picker lists it, it is read-only and it holds nothing but what a test adds to it.
- **A provider that the test builds, not files on the phone.** The folder test needs no picker, no storage access and no file outside the app, and only a provider can hold an open. Step 8's folder of real files stays the check of a real provider.
- **Other apps' screens are asked for, not opened,** and the details screen is recreated, not rotated, so a run leaves the phone's settings alone.

**Blockers**
- **The S26.** `FolderScanOnDeviceTest` and `ReviewScreensTest` need a device (steps 3 and 10). No device connection is available here, and the DroidBridge connector of the legacy S23 answered 503 on 2026-12-20 and 2026-12-23. Checkpoint 14's other device blockers are unchanged.
- **CI.** Still unobserved on GitHub Actions.

### 2026-12-24 · Issues 13.6 and 14, checkpoint 16

**Issue 13.6: the instrumented suites on emulators, 9114e7a (run here on two emulators without hardware acceleration; GitHub has not run the new job, see Blockers)**

| Step | Failing test first | Result |
|---|---|---|
| The CI job | The guards in `tests/test_reference.py`, before the job existed. | `android.yml` runs both channels' suites on Android 9, 11, 13 and 17, and on Android 17 with 16 KiB pages, from the APKs that its build job kept. |
| The device check on Android 9 | `tests/test_device_check.py`, after the first run on an API 28 emulator had failed. | `tools/device_check.py` reads the page size on Android 9, whose shell has no `getconf`, from the kernel's own listing. |
| The stop tests | None on the host. | They check what a stop did before how long it took, and send each step's time to the run's record. |

**On emulators here.** Both ran without KVM, in software. On Android 17 the app took 26 and 27 seconds to start. Only what it did counts, not how long it took.
- **Android 9** (API 28, `default` image). Both harmless fixtures gave the right result through Android's own file picker, with the same digests as `tools/scan.py`. A folder chosen in Android's folder picker was scanned whole, a ZIP's files included. The check of installed apps asked first, and "Not now" started nothing. Then it checked 90 of 90 apps. After Android had closed the app in the background, the details screen said that its details were not kept.
- **Android 9, the suites.** Both channels' suites ran on two states of the app, after the base channel's had run alone on a6bfd53. With a1e3f37's APKs 16 of 19 tests passed in each channel, and what failed led to the fixes below. With f0681f0's, the same bytes as 7087049's, 18 of 19 passed in the base channel and 18 of 19 in the inventory channel. The one test that still fails in both asks that a stop ends a folder scan within 2 seconds, as the screen shows it. It took between 2.0 and 2.6 seconds in each run of the suites. A build with time stamps showed where the time goes: the scan ended 0.5 seconds after the provider had let go of its file, and what followed was the main thread drawing the progress and the result, which takes this emulator seconds. The limit stays, because it is the plan's. Only a phone can show whether the app keeps it.
- **Android 17** (API 37, `aosp_atd` image, which has no file picker). It boots here once two of Android's own time limits are raised, as root on this test image. The base channel's suites ran first with 9114e7a's APKs, 15 minutes after the boot: 11 of 17 tests passed. Five of the others stopped at a time limit. In the sixth the app had not finished a picked APK's signature check, and the test did not print why. Both channels' suites then ran with f0681f0's APKs, the same bytes as 7087049's, once the emulator's load had fallen: 18 of 19 tests passed in the base channel and 18 of 19 in the inventory channel. Both harmless fixtures, chosen through the test provider, gave the right result each time, and the signature check passed. The one test that still fails is the 2-second stop, which took 3,183 and 2,042 ms.
- **Android 17, by hand,** with the inventory channel's APK. The check of installed apps asked first, and "Not now" started nothing. After "Allow and check" it checked 135 of 136 apps completely, within 5 minutes, and named the last one: the APK of Android's WebView has 333,998,538 bytes, and the app reads at most 256 MiB. Once Android had closed the app in the background, no result was left, as the notice promises. This image has no file picker and no folder picker, so both buttons had nothing to open, and the app went on. The message that it shows then could not be seen there, because the image has no System UI.

**Issue 14: release preparation, 03b30d4 to 7087049 (done on the host; nothing was released, and no production key, address or contact exists)**

| Step | Failing test first | Result |
|---|---|---|
| 14.1 fixed inputs | `tests/test_dependency_locks.py`, before the build was changed. | Every Gradle configuration and the build script's own classpath are locked to exact versions, and Gradle checks each file it downloads against one of 838 digests. The build runs on JDK 17 whichever JDK starts it, and on Rust 1.97.0. |
| 14.2 what ships | `tests/test_third_party.py`, 23 of its tests against stubs, and the others as the tool grew. | `third_party/inventory.json` lists 166 components: 64 Java and Kotlin modules, 90 crates and 12 written by hand. From it come `third_party/NOTICES.txt`, with 22 license texts, and a CycloneDX 1.6 bill of materials. |
| 14.3 the notices in the app | `NoticesActivityTest`: all 4 tests failed for the missing screen. | "Third-party licenses" and "Privacy policy" on the main screen each open the whole text. |
| 14.4 the release contract | `tests/test_release_apk.py`, against stubs. | `tools/check_release_apk.py` reads a built APK and names everything in it that a release of that channel may not have, or lacks. Both real release APKs pass. |
| 14.5 the rehearsal | `tests/test_release_rehearsal.py`, against stubs. | `tools/release_rehearsal.py` builds the commit twice in separate places. It passed at 7087049. |
| 14.6 the withdrawal drill | `tests/test_withdrawal_drill.py`, `ScanReportTest`, `StoreLookupTest` and `SignedUpdateRoundTripTest`: the app said nothing about a withdrawn record. | `tools/withdrawal_drill.py` publishes a wrong record, withdraws it and offers it again. The app now says when a source withdrew a record that matched. |
| 14.7 CI | `tests/test_osv_scan.py` and the workflow guards in `tests/test_reference.py`. | A release candidate built by hand on two machines, and a weekly scan for known vulnerabilities. Neither has run on GitHub. |
| 14.8 documents | `tests/test_release_docs.py`; `InventoryDisclosureTest` and `InventoryConsentTest` failed for the missing fact. | `SECURITY.md`, `CHANGELOG.md`, the privacy policy, the incident runbook and the release checklist, with 18 marked places that only the maintainer can fill in. |

"Refined in 14." in `docs/Execution_Plan.md` describes each part. What was measured:
- **Changed inputs stop the build.** On a clone of 7087049, nine changed inputs were refused, one at a time: in Gradle another digest for a file, a file that is not listed, a repository that serves a file with one byte more, a newer version than the locked one, a library that is not locked, and another digest for Gradle itself; in Cargo another digest and another version; in pip another digest. If the build file asks for an older version than the locked one, Gradle goes on with the locked one.
- **The bill of materials.** The one for 7087049 is valid against CycloneDX 1.6's own JSON schema. It names 167 components: the 166 above and the indicator data.
- **The rehearsal.** Both builds of 7087049 gave the same bytes in each channel. The release contract held, signing changed only the signing block, the signatures verified, and the signed APKs were aligned to 16 KiB pages. The first build started with an empty Gradle home. It got its libraries from a small server on this machine that holds what the two public repositories had served here before: a first try, on a1e3f37, that asked them directly had 124 files after 14 minutes, because Maven Central refused this container's shared addresses again and again, and was stopped. Gradle checked each file against the list of digests as always. The second build asked for no file at all. The run took 7 minutes and 2 seconds and needed at most 3.8 GB of disk space.
- **The drill.** At 7087049 a harmless file was "Review" while a wrong record named it. After the correction it had no known match, and its result said that a source had withdrawn its record. The publish command refused to sign the old state again, and the app refused it as stale when it was signed all the same. It took 14 seconds.
- **Known vulnerabilities.** OSV knew 53 advisories against the 519 locked Java, Kotlin, Rust and Python dependencies on 2026-12-24. All of them are in 21 module versions that only the build's own tools use. None is in the app, and each has an answer.

**Found on the way**
- **CI had failed for two weeks, and the checks here did not show it.** GitHub's public Actions pages were read on 2026-12-23 for the first time. The Android build passed until December 6 (cd3f4fe). All 15 runs of December 7 and 8 failed at the tests that need python-tuf. Four of them signed a feed dated 2026-12-05, whose timestamp expires after 48 hours, and python-tuf's client goes by the real clock. The gates here reported these tests only as skipped, because python-tuf is not installed by default. The tests now sign with the current time, `docs/Android_and_Release.md` names the commands that include them, and a host test compares those commands with CI's. All tests also pass with a clock that is ahead: the Python ones by 40 days, 7 months and 10 years, the JVM ones by 400 days.
- **The app never read withdrawals.** Checkpoint 4 left it to issue 11 to say so in results, and that was not done. The store kept them, so a file whose record had been withdrawn only stopped matching. The result of a single file now says why.
- **The notice before a check of installed apps left one fact out.** A check also reads when each app was last updated, to notice a change while it runs. The notice and the new privacy policy both name it now, a test compares the two, and whoever accepted an earlier notice is asked again.
- **`serde_json` 1.0.154 had three advisories**, in a part that the update bridge does not use. It is now 1.0.157.
- **`apksigner` changes more than it has to.** Left to itself, it adds JAR signature files and changes the padding between the files, so the signed APK is no longer the reproducible one plus a signature. Three options prevent that, and `docs/Release_Checklist.md` names them.
- **An update address given on Gradle's command line** would have made an APK that no commit explains. The release check accepts only the one that `gradle.properties` names in the commit.
- **A commit that names an update server failed the project's own tests.** The release checklist asks for such a commit, and for every test on it. Five of the app's tests failed there, because they expect a build without a server, and the emulators in CI would have asked that server for updates. Only release builds read the address from the commit now. A debug build, which the tests run, takes one from the command line alone.
- **The release check would have refused every real release.** For release builds alone, the Android Gradle plugin adds a start-up profile, a list of methods to compile at installation. No test file had one; the first real release APK did.
- **Maven Central limits how much one address may download.** The first real rehearsal stopped after 47 seconds at HTTP 429, too many requests. Asking more often did not solve it. The answers say why: this container shares its outgoing addresses with others, some of them were over their limit, and for one of Robolectric's large files they named waits of 8 to 18 hours. Maven Central's operator asks for fewer downloads, not for more tries. So CI now keeps the libraries that Gradle downloaded, the rehearsal's second build takes over those of the first, and Gradle asks seven times with longer waits instead of three times within seconds. Gradle checks a file from its cache against its digest like any other.
- **The list of digests was not complete.** The second real rehearsal showed it: a build from an empty cache stopped at three files without a digest. Gradle reads some files only when it meets a library for the first time, and the list had been written again over a filled cache. It has been written again from an empty cache, with nine files that the first list lacked, and `docs/Android_and_Release.md` says why that matters.
- **An update had been put off and forgotten.** The plan called for the Android Gradle plugin 9.3.3 in issue 01, and checkpoint 1 moved it to issue 14. Its release notes list DEX files that now and then fail Android's verification and crash the app as it starts, and the fix is in the part that writes every DEX file. The build uses 9.3.3 now.
- **The project's own tests used the key of whoever ran them.** Three test files commit to throwaway repositories, and git followed that person's settings there. With a signing program that fails, 43 tests failed, and `tools/verify.py` with them. Since cc85148 these repositories have settings of their own, and a test runs one case of each file with a failing signer and with a hook that refuses.
- **A record could name another project's commit.** The source archive has no `.git` folder. Without one, `tools/device_check.py` recorded that no tracked file had been changed, which it could not know. Unpacked inside another git repository, it recorded that project's commit, and so did the withdrawal drill. Since 681cb3a the device check records both as unknown, and the drill stops. The rehearsal had always stopped there.
- **A test failed now and then because of the clock.** The unpacked source archive was verified on its own, and one test failed there: it builds the same JAR twice and expects one digest, but the JAR carried the time, in steps of two seconds. All Python tests were then run with a clock that runs 100 times too fast. That found one more test that depends on time, by a limit of one second. Both are fixed in d8e8a42. Since then the archive has passed `tools/verify.py` alone and inside another repository.
- **A step of CI could fail by chance.** The upstream TUF conformance suite gives several calls of one test the same time. If the first call takes longer than the second one needs to get that far, the clock seems to go back, and the update bridge refuses that, as it should. The replay of CI's build job failed there once, and then 2 of 30 repeated runs did. Since 9e65e8b the suite's client waits until its clock has caught up, and none of 100 runs failed. The app is unchanged.
- **A single character could end the device check.** The tests were run with other default languages, time zones and encodings. All passed in Turkish and in Arabic. With ASCII as the encoding, `tools/device_check.py` ended with a traceback over a character that it could not print, and its exit status said that a test had failed. That is fixed in 85382b4, and all tests pass that way now.
- **`SHA256SUMS` belongs to the handoff.** It lists the files of 3e7bed9, so every file changed since then fails against it, and nothing said so. It says so now.
- **The app needs a phone with a 64-bit ABI, and no document said so.** It holds the update bridge for two 64-bit ABIs only. The decision record of issue 03 said that a 32-bit phone would just get no updates. Android 9's and Android 17's own source says otherwise: they refuse an APK whose native libraries fit none of the phone's ABIs. The record, the changelog and the maintainer's list of decisions say it now.
- **One open item was on no list of the maintainer's.** A check for updates while the phone's clock runs ahead stops all later updates until the real time has caught up, or until the app's storage is cleared. The decision record has said since issue 03 that this needs a design. It still does, before a build names an update server. No build names one yet, and `docs/Release_Checklist.md` has the item now.
- **Gradle reports success when a download fails** while it lists dependencies. The first inventory therefore lacked modules. The tool now stops when a module's own metadata names a file that has no digest.
- **`InstalledSignersOnDeviceTest` ran on Android 9.** Before Android 13 an app's signers are read in another way, which had not run anywhere since checkpoint 8. It gives Android's own answer.

**What the first complete runs on Android 9 found.** Robolectric has only Android 17's code here, so no test on the host had shown these three. All are fixed in f0681f0.
- **A stop could wait for a provider.** A stop closes the stream of the document that is being read. Android 9 does not wake a read that waits for more of that stream, so the screen's one reader thread, and every later scan with it, waited until the provider went on. On every Android release, a listing or a lookup of the folder scan had the same fault, because Android's `DocumentsProvider` does not pass a stop on. Now each read, listing and lookup runs on a thread of its own, at most 4 at a time, and a stop waits at most 2 seconds for it. The test for this had passed in six of its seven runs there, because its stop could come before the read had begun to wait. It now makes sure of that: with the old app it failed twice, and with the new one it passed twice.
- **Most paragraphs of the notices were announced as disabled.** Up to Android 12 a list tells a screen reader that a row which cannot be chosen is disabled, unless the row has an accessibility delegate of its own. The rows had one, but a list takes it from every row that it uses again, so the paragraphs kept it only until the first scroll. A row now gets it whenever a paragraph is put into it.
- **The inventory channel's scope test was wrong, not the app.** It expected the permission to see every app, which Android has known only since Android 11. Android 9 shows every app without it, and the app already allowed for that.

**The final review.** The code, the resources, the build scripts, the tools and the workflows were read once more, with crafted input tried where it could matter. The tests were read again only where a change touched them. Each fault below was fixed after a test had failed for it.
- **A crafted APK could end the app.** apksig reads nested data by recursion and keeps every section of a manifest in memory, and the app caught only exceptions there. An APK of 2 KB overflowed a stack of 1 MiB, and one of 5.7 MB filled a memory of 256 MiB, on a computer. The app would have ended before it showed what the file's hash had found. The signature now counts as not checked, and the finding stays.
- **Crafted names could freeze a screen.** Android draws every line of a text, seen or not. The details of a ZIP with 2,000 long names took 42 to 45 seconds to open, with Android's own text code on a computer. A result now writes out at most about 90,000 characters of names and findings and counts the rest, and the same screen opens in 0.9 seconds.
- **A stream that broke off could count as the whole file.** A cloud provider may send a document through a pipe, and a pipe ends the same way whether everything came or the connection was lost. A single file cut short that way got a digest and could get "no known match". Such a read is now incomplete when the provider says how large the document is. The folder scan already compared the two.
- **Without a file picker the app crashed.** On a phone that has none, or has it turned off, both buttons that open one now show a message.
- **A folder's provider could fill the memory** with document IDs of any length. One of more than 16,384 characters now fails its folder's listing.
- **A signed catalog nested very deep** ended the update check in an error instead of a refusal, and a check that ended so was not recorded in the update status. Both are fixed. Such a catalog needs the publisher's keys.
- **The publisher's tool checked too little.** It signed with keys that the repository's root does not name, and under a root that had expired, so that no app would have accepted the result. Its files were readable by their owner only. A catalog could grow larger than the app reads, and a text could hold a control character that Android refuses and a computer accepts.
- **No fault, but a question not asked in these documents before:** whether app data can go to a phone of another platform, which Android has offered since 16 QPR2. Android 17's own code allows it only to an app that sets `allowBackup` and names its counterpart there. This app does neither.

Gate at 7087049, from scratch (`--rerun-tasks`), on 2026-12-24. The build runs on JDK 17 and the app's JVM tests on JDK 21:
- `python3 tools/verify.py`: 284 Python tests (21 skipped without python-tuf) and 11,770 Java engine checks in 161 tests.
- `TUF_REFERENCE_REQUIRED=1 build/python-tuf/bin/python -m unittest tests.test_tuf_vectors tests.test_sign_feed tests.test_withdrawal_drill`: all 28 tests, those that need python-tuf included.
- `python3 tools/check_rules.py rules/rules.json`: `ats-rules-v1` revision 1, 0 rules.
- `python3 tools/make_test_apks.py --check`: the 3 test APK templates match aapt2's output.
- `./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient` passed, with all 181 tasks executed:
  - The app ran 483 JVM tests in 63 classes in each channel, 35 more than at a6bfd53, and `:update` ran 14, with no failures.
  - Lint: 0 errors, with 7 warnings in each channel: a newer Gradle, newer versions of four libraries (one of them named twice), and the missing icon. Of a6bfd53's 9 and 8 warnings, the two about free space are gone (see Decisions), and the one about a newer BouncyCastle, a test library, is now reported in both channels instead of one.
- `zipalign -c -P 16 4` accepted both channels' APKs and both test APKs.
- The commands of CI's build job, step by step in a new clone, with empty Gradle and Cargo homes, Python 3.12 and JDK 17: all passed, in 9 minutes. The drill and the upstream TUF conformance suite (90 passed, 29 expected failures) are among them. Gradle asked the server on this machine, as in the rehearsal.
- 660 planted faults, one at a time, in the tools, the guards, the workflows and the new code of the app: all were caught in their last runs. The first runs had missed 55, and each miss led to a better test or to simpler code.

Artifacts at 7087049 (two clean builds in different places, identical: the gate's, and that of CI's build job run in a new clone):
- Base debug APK `app/build/outputs/apk/base/debug/app-base-debug.apk`: SHA-256 `b05a74498c0e49ddb4032d070f468320115e98ecc0b0c2b75c47b05d3fb6d960`, 16,575,361 bytes.
- Inventory debug APK `app/build/outputs/apk/inventory/debug/app-inventory-debug.apk`: SHA-256 `b000bd969d9719465ed00e26414e30b57be045e0faf123bb7a112b4d1040bf6a`, 16,575,389 bytes.
- Test APKs: base `4a5b52790f55393b611f7d624eed9540f71f3eebbcc6a107c5431b0e7918f121` (1,103,798 bytes), inventory `86fa36405154346fbdef0ae9524f0b45ef4758f8bd5c193bdf3c89ac602c3d21` (1,103,798 bytes).
- Unsigned release APKs, from the rehearsal: base `55743dfdde94c3ef0e486c4e335246b0db2d34fc08110c62ba02caaff49727da` (14,362,269 bytes), inventory `879fb891542073e77be15270ae2b5f0ca63bd27c3af0d48394f4d02c675ec693` (14,362,321 bytes).
- e21e7b3 came after this gate and corrects documents only. `python3 tools/verify.py` passed there, and a build from scratch gave the same four debug APKs. A release APK's bytes change with every commit, because it names its commit.

Commands:
```bash
python3 tools/verify.py
TUF_REFERENCE_REQUIRED=1 build/python-tuf/bin/python -m unittest tests.test_tuf_vectors tests.test_sign_feed tests.test_withdrawal_drill
python3 tools/check_rules.py rules/rules.json
python3 tools/make_test_apks.py --check
./gradlew --rerun-tasks :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :update:conformanceClient
python3 tools/release_rehearsal.py --work NEW_DIRECTORY
build/python-tuf/bin/python tools/withdrawal_drill.py --work ANOTHER_NEW_DIRECTORY
python3 tools/osv_scan.py
python3 tools/check_release_docs.py
python3 tools/device_check.py --suite suites --channel base
python3 tools/device_check.py --suite suites --channel inventory
```

**Decisions**
- **One JDK for the build.** JDK 17 and JDK 21 compile the engine to different bytes, so the build picks JDK 17 itself. The app's JVM tests still run on JDK 21, because Robolectric's Android 17 needs it.
- **SHA-256 digests, not publishers' signatures.** The verification metadata records what Google's repository and Maven Central served on the day it was written. Checking signatures as well would mean deciding whose keys to trust for the 371 locked modules.
- **Licenses are chosen by a short list,** Apache-2.0 first where a component offers a choice, and an unknown license stops the tool. These choices are mine and not legal advice.
- **Known vulnerabilities in the build tools are answered, not hidden.** Each answer has a reason and ends on 2027-06-30, and holds only while the module is not in the app.
- **Only the update that fixes a fault here.** Newer versions of Gradle, of the plugin and of four libraries exist. Lint names all of them but the plugin's. Each is the maintainer's to take, in a commit of its own (`docs/Release_Checklist.md`).
- **Free space stays what is free now.** Checkpoint 6 left open whether an update should also count what Android could free by clearing caches. It should not: an update needs about 33 MiB, Android clears caches itself long before so little is left, and an update can wait. The code says so now, and two lint warnings are gone.
- **The app has no icon yet.** It is on the maintainer's list with the app's name.
- **The bill of materials is not stored in the repository,** because it belongs to one commit and one version.
- **A production key never passes through these tools.** The rehearsal makes its own key and deletes it.

**Blockers**
- **The maintainer's decisions**, in `docs/Release_Checklist.md`: the app's name and publisher, where to publish, the signing key, the update server and its keys, and the contacts. `python3 tools/check_release_docs.py` names every place that is still open.
- **The S26.** No device connection is available here, and the DroidBridge connector of the legacy S23 answered 503 again on 2026-12-24. No test has run on a physical device.
- **CI.** GitHub has started no job since 2026-12-19: "The job was not started because your account is locked due to a billing issue." The run of 2026-12-24 for 7087049 says the same. Only the account's owner can clear that. Because of the failing step above, no later step of the build job has run on GitHub since December 6 either. Here every command of its build job passed at 7087049, in a new clone (see the gate). The emulator job, the release candidate and the weekly scan have never run on GitHub, and the last two can be started by hand or on schedule only once they are on the default branch. The daily candidate on `main` ran until December 18. Its runs of December 9 and 13 failed, for reasons that only their logs tell, and reading those needs a sign-in.
- **The pull request.** Opening one from here was refused again on 2026-12-24, with HTTP 403, "Resource not accessible by integration": this session may push to the repository but not open pull requests. The account's owner can connect GitHub again and install the Claude GitHub App on the repository at https://claude.ai/connect-github, or open the pull request from the page of the branch `work/execution`.
