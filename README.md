# Android Threat Scanner

An open-source starting point for an Android malware scanner. Pick one file and the starter computes its SHA-256 locally, looks it up in an indexed SQLite database and explains the result. It ships with 3,228 exact-file indicators from Échap's surveillance-app research. The full development plan extends this into a multi-source scanner with signed daily updates, APK identity checks and independent accuracy evaluation.

## Give it to Claude

Extract the ZIP, open the `android-threat-scanner` folder in Claude Code and paste [the master prompt](prompts/Claude_Master_Prompt.md). The default is plan-then-build. The prompt also supports a planning-only pass. The execution plan and validation contracts are already in the repository.

| What you need | File |
|---|---|
| Ordered issues, dependencies and acceptance tests | [Implementation plan](docs/Implementation_Plan.md) |
| Detection policy, advanced database model and accuracy gates | [Detection and accuracy](docs/Detection_and_Accuracy.md) |
| Daily builder, source admission and secure update design | [Daily updates](docs/Daily_Updates.md) |
| Device matrix, Android limits, build and release steps | [Android engineering](docs/Android_and_Release.md) |
| Observed validation results and outstanding checks | [Verification](docs/Verification.md) |
| Security, permissions, data flows, licenses and what is still open | [Security and compliance self-assessment](docs/Security_and_Compliance.md) |
| Steps of a release, and what only the maintainer can fill in | [Release checklist](docs/Release_Checklist.md) |
| What to do when something published is wrong or a key is lost | [Incident runbook](docs/Incident_Runbook.md) |
| How to report a vulnerability, the draft privacy policy, what changed | [Security policy](SECURITY.md) · [Privacy policy](docs/Privacy_Policy.md) · [Changelog](CHANGELOG.md) |
| Next open issue | [Status](docs/Status.md) |

## Run the starter

The Python reference tools use the standard library. Host verification also compiles and runs the Java class used by the Android app. From the extracted project root:

```sh
python3 tools/verify.py
python3 tools/scan.py fixtures/self-test.txt
python3 tools/scan.py fixtures/ordinary.txt
```

The expected results are `TEST_MARKER` and `NO_KNOWN_MATCH`. Each file scan also prints `report`: the same ScanReport v3 fields the app uses, with `verdict` `SELF_TEST` or `NO_KNOWN_MATCH`, `coverage` `COMPLETE` and no `flags` for these fixtures, and `rules`, the revision of the project's rule set (`rules/rules.json`) the file was checked against. A read that stops early gets `coverage` `INCOMPLETE`, a `reason`, no digest, no verdict and no rule set. A rule set that cannot be read stops the scan the same way, as `DATABASE_UNAVAILABLE`. To inspect a published digest without handling the file, use the metadata-only lookup:

```sh
python3 tools/scan.py --lookup 2f3bc9ebe8c249f0416f5b0367f34b4b8f6aaa7d351dc5b4912fe2558491b6b7
```

The expected result is `SOURCE_LISTED` with `digest_lookup_only` coverage. It identifies an exact upstream entry. It supplies no malware accuracy estimate.

With JDK 17, JDK 21 for the app's JVM tests, Android SDK 37, NDK 28.2.13676358 and [rustup](https://rustup.rs), build the development APK. Rust builds the update bridge for the host tests and for the APK; add `-PtufBridge=off` to build without it.

```sh
(cd native/tuf-bridge && rustup toolchain install)
./gradlew :engine:check :update:test :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug
```

Open the debug app and choose either harmless fixture through Android's file picker. The app requests no runtime permissions. Its manifest declares `INTERNET` for signed updates, and WorkManager merges `ACCESS_NETWORK_STATE`, `WAKE_LOCK` and `RECEIVE_BOOT_COMPLETED`.

The build makes two channels of the app. The base channel, the default, checks only the installed apps that Android shows it, and its results say so. The inventory channel also requests `QUERY_ALL_PACKAGES`, so that "Check installed apps" covers every app of the user. Google Play allows that permission for antivirus apps only after a Permissions Declaration Form. Both channels show a notice and ask for consent before their first check of installed apps. `:app:testDebugUnitTest`, `:app:assembleDebugAndroidTest` and `:app:lintDebug` run for both channels. A build has an update path only when it is given `updateRepository`, an https URL, and `updateRoot`, a root.json: a release in `gradle.properties`, a debug build with `-P` on the command line. Without them the app scans with the bundled data. See the [security and compliance self-assessment](docs/Security_and_Compliance.md). The expected APK path, CI recipe and stock S26 verification steps are in the Android guide.

## What ships

| Included now | Planned for release |
|---|---|
| Android source, picker, local streamed digest, 256 MiB limit, source-listed review, test marker, timeout and cancellation. A picked APK's signature, checked with apksig on the bytes that were hashed, with its signers. The files inside a picked ZIP or APK, and the files in a chosen folder. The project's rule set, bundled in the APK and checked for each picked file and each installed app: a verified APK as its release, and an installed app with the permissions it requests and the services and receivers it declares; it holds no rules yet | Installed apps' signers on screen, a picked APK's permissions and components for the rules, and reviewed production rules |
| Checks of installed apps' base and split APKs with their scope and the signers Android verified, a re-read on change, and a notice and consent before the first check; base and inventory channels | A Play Permissions Declaration for the inventory channel's `QUERY_ALL_PACKAGES` |
| Details of each result, and a false-positive report that leaves the phone only if the user shares it. The licenses of the software in the app, and a draft privacy policy | An address for those reports, and the maintainer's name and contacts in the policy |
| Attributed, pinned SQLite seed and normalized hash list, metadata-only candidate builder and read-only daily GitHub workflow | Protected publisher with production TUF keys and a production update host |
| TUF-verified updates (tough), atomic activation, daily and manual checks with a status section, and withdrawal of wrong records, tested against a local signed feed | Updates from a server that people can reach |
| Locked and verified dependencies, a list of what ships with its licenses, a bill of materials, a rehearsal of a release in two separate builds, and a scan for known vulnerabilities | A release signed with the maintainer's key |
| Host scanner, test corpus of harmless text, portable digest tests, metric calculator and evaluation tooling. Accessibility checks, device tests that have run on emulators, and a performance harness that still needs a phone | Blinded evaluation, device results on the S26 and measured Android release claims |

The target data in `seed/` retains CC BY 4.0. The project code is licensed under Apache-2.0. See [attribution](NOTICE), [data provenance](seed/provenance.json), [code license](LICENSE) and [data license](licenses/CC-BY-4.0.txt).
