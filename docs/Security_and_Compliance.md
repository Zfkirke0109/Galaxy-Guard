# Security and compliance self-assessment

As of 2026-12-06, branch `work/execution` after issue 09.5. This is the project's own review against public standards. **It is not a certification.** No external lab has assessed the app, and the app has not run on a device in this environment (see `docs/Status.md`).

The app hashes files that the user chooses and, in a check that the user starts, the APK files of installed apps. It does this on the device and compares the digests with indicator data. For a chosen file that is an APK, it also checks the signature on a private copy of the bytes it hashed and names the signers (issue 09.5). It checks each file and each installed app against the project's rules, which ship in the APK; for an installed app those rules can use its version, the signers Android verified, the permissions it requests and the services and receivers it declares (issue 10.5). The data is bundled, and a configured build updates it from a signed repository. The app has no accounts, analytics or uploads.

## OWASP MASVS self-check

The control IDs are from [OWASP MASVS](https://mas.owasp.org/MASVS/): 24 controls in 8 groups. The topic column is this project's summary; the control pages give the normative text. **Met** means that the evidence column names a check that ran. **Open** names what is missing and whose decision it is.

| Control | Topic | Status | How, and evidence |
|---|---|---|---|
| MASVS-STORAGE-1 | Data at rest | Met | The evidence database and the trusted TUF metadata are in `noBackupFilesDir`. Update status and the network preference are in app-private preferences. Nothing is written to shared storage, and the app keeps no list of scanned files or installed apps: a check's list of apps and its results stay in memory, and saved state holds only whether a check was running. Consent to that check is one number in app-private preferences. Evidence: `AppUpdatesTest` (TUF metadata location); a source search finds no `getExternal*` call. |
| MASVS-STORAGE-2 | Data leakage | Met | `allowBackup="false"`, and the data extraction rules exclude every domain from cloud backup and device transfer. Android documents that, for apps that target Android 12 or later, `allowBackup="false"` alone does not stop device-to-device transfer on some manufacturers' devices. The app does not log: a source search finds no `android.util.Log` or `printStackTrace`, and the native bridge installs no logger. Evidence: `test_backup_and_device_transfer_exclude_app_data`. The recents screen is open item 1. |
| MASVS-CRYPTO-1 | Cryptography | Met | File identity uses SHA-256 from the platform's `MessageDigest`. Update authenticity comes from TUF signatures, which tough verifies with aws-lc-rs. APK signatures are verified by Google's apksig on the platform's security providers, and a signer is named by the SHA-256 of its certificate. The project implements no cryptography of its own. |
| MASVS-CRYPTO-2 | Key management | Met in the app | The app holds no private keys or secrets. It ships only the public keys in the TUF root.json that the build is given (`-PupdateRoot`). The production roles and keys are open: they are the maintainer's (`docs/Daily_Updates.md` §4). |
| MASVS-AUTH-1 to -3 | Authentication | Not applicable | The app has no accounts, server sessions or operations that need authentication. |
| MASVS-NETWORK-1 | Secure traffic | Met | The app uses HTTPS only. `usesCleartextTraffic="false"` is set. The build and `UpdateConfig` refuse a repository URL that is not https. `HttpsFetcher` refuses other origins and redirects and validates certificates with the platform. Evidence: `UpdateConfigTest`, `HttpsFetcherTest`, and the build's refusals (`docs/Verification.md`). |
| MASVS-NETWORK-2 | Identity pinning | Met for content | Update content is pinned to the publisher's TUF root keys. A compromised server or certificate authority cannot activate data, and expired metadata cannot activate data either. The TLS connection is not pinned, so an attacker with a trusted certificate could block or observe update requests but could not change the data. See `docs/Update_Client_Decision.md`. |
| MASVS-PLATFORM-1 | IPC | Met | In the merged manifest, the only exported components are the launcher activity and three library components that need system-only permissions: `SystemJobService` (`BIND_JOB_SERVICE`), and `DiagnosticsReceiver` and `ProfileInstallReceiver` (`DUMP`). Both channels have the same components; the inventory channel adds one permission. The fixture provider exists only in debug builds and is not exported. WorkManager's foreground service is removed. Files arrive only through the system picker. Evidence: `MergedManifestPermissionsTest` in each channel, the manifest checks in `tests/test_reference.py`, and both release manifests (checkpoint 7). |
| MASVS-PLATFORM-2 | WebViews | Not applicable | The app has no WebView (source search). |
| MASVS-PLATFORM-3 | User interface | Partly met | Source data, such as source IDs and revisions, appears as plain text, and the result and status views do not detect links. Screenshot and recents protection is open item 1. |
| MASVS-CODE-1 | Platform version | Open: maintainer decision | `minSdk` is 28 (Android 9), which no longer receives platform security updates; `targetSdk` is 37. Raising `minSdk` trades reach for platform security. |
| MASVS-CODE-2 | App updates | Open: depends on distribution | Indicator data updates are signed, and stale data cannot activate. The app itself has no forced-update mechanism; that depends on the distribution channel. |
| MASVS-CODE-3 | Vulnerable components | Met on 2026-12-05 | An OSV query for the 63 Maven modules on `releaseRuntimeClasspath` and the 90 crates that the Android bridge links found no advisories. Issue 09.2 added apksig 9.5.3, the latest stable release, which has no dependencies; OSV lists no advisories for it or for the test-only BouncyCastle 1.86 modules. Cargo builds use `--locked`. Gradle dependency locking and verification, and a recurring scan, are open (issue 14). |
| MASVS-CODE-4 | Untrusted input | Met | File reads are streamed and bounded at 256 MiB, and an incomplete read gives no verdict. Update data is verified by TUF before it is parsed. A catalog is limited to 4 MiB, a generation's record files to 32 MiB, and the importer validates every record. Source text is treated as data. Installed APKs are read through the same bounded stream; package and split names and paths from the platform are compared and opened, never interpreted. Before apksig reads an APK, its signature check refuses a file over 256 MiB and a central directory, signing block or whole-read entry over 16 MiB, and it stops on cancellation or after 30 seconds, checking at least every 64 KiB. An APK's name and version count only with a verified signature, and the screen shows a name only if Android would accept it as a package name. A chosen APK's signature is checked on a private copy of the bytes that were hashed, so another app cannot swap the file between the two; the copy is written only for a file that starts like a ZIP, never below 768 MiB of free space, and never outlives its check. A picked file that starts like a ZIP is listed by a bounded reader in the engine (issue 11.1), from that same private copy and within the scan's deadline. The reader reads only stored and deflated members, within 2,000 entries, one nested level, 32 MiB per member, 128 MiB in all, a 100:1 ratio once 1 MiB has expanded and 30 seconds. It gives a reason for every member it does not read. It reports, never resolves, a local header that disagrees with the directory, an ambiguous or duplicate name, entries that share bytes and bytes that no entry accounts for. Only a member read whole is looked up, and an archive is said to match nothing only when every member was. The file and its members are checked against one generation of the data. A name from an archive is shown with its control, formatting and invisible characters as code points, so it cannot reorder or hide the text around it. Evidence: the engine suite, the importer tests, `SignedUpdateRoundTripTest`, `SplitInventoryTest`, `ApkIdentityLimitsTest`, `ApkStagingTest`, `PickedFileTest`, `ApkTextTest`, `ArchiveBudgetTest`, `ArchiveScanTest`, `StoreLookupTest` and `ArchiveTextTest`. |
| MASVS-RESILIENCE-1 to -4 | Resistance to tampering and analysis | Not implemented | The app has no root, emulator, tamper or debugger detection, and no obfuscation. It holds no secrets to protect, and its trust anchor is public. Whether these controls are in scope is the maintainer's decision; a certification profile may require some. |
| MASVS-PRIVACY-1 | Data minimization | Met | The app requests no runtime permissions. Each file comes through a per-file picker grant. The base channel requests no package-visibility permission, and its checks of installed apps cover only the apps Android shows it, as each result says. The inventory channel adds `QUERY_ALL_PACKAGES`, a normal permission granted at installation, so that a check covers every app of the user. Both read the list of apps only in a check that the user started, after consent. Evidence: `MergedManifestPermissionsTest` in each channel, `test_only_the_inventory_channel_requests_broad_package_visibility` and `InventoryDisclosureTest`. |
| MASVS-PRIVACY-2 | Identification | Met in the app | The app has no identifiers, analytics or uploads. Update requests carry a fixed User-Agent, `ThreatScannerUpdate/1`, and no cookies (`HttpsFetcherTest`). The update host still sees each request's IP address and time. |
| MASVS-PRIVACY-3 | Transparency | Partly met | In-app text says that scanning happens on the device and credits the data source. Before the first check of installed apps, a notice says what is read and how it is used, and that the app does not save, upload or share the list or the results (`InventoryDisclosureTest`). The privacy policy and the Play Data safety form need the maintainer's host and contact. |
| MASVS-PRIVACY-4 | User control | Partly met | Users choose the files to scan, and start and stop each check of installed apps; "Not now", back or leaving the notice reads nothing. They can start an update check or limit update checks to unmetered networks. A configured build has no switch to turn automatic checks off (open item 6). |

## Permissions and exported components

Each channel's merged manifest requests only these permissions. `MergedManifestPermissionsTest` runs in each channel and fails on any addition.

| Permission | Protection level | Why |
|---|---|---|
| `INTERNET` | normal | The update client downloads signed data. Nothing is uploaded. |
| `ACCESS_NETWORK_STATE` | normal | WorkManager's network constraints. |
| `WAKE_LOCK` | normal | WorkManager holds wake locks while a check runs. |
| `RECEIVE_BOOT_COMPLETED` | normal | WorkManager reschedules the daily check after a reboot. |
| `${applicationId}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | signature | androidx.core's guard for the app's own non-exported receivers. |
| `QUERY_ALL_PACKAGES`, inventory channel only | normal | Lets a check of installed apps cover every app of the user. Google Play allows it for antivirus apps after a Permissions Declaration Form, and requires a prominent disclosure and consent (open item 7). |

WorkManager also merges `FOREGROUND_SERVICE` and `SystemForegroundService`. Both are removed, because no worker runs in the foreground: only expedited work or `setForeground` would start that service. The app requests no runtime (dangerous) permission. It also does not use all-files access, accessibility, VPN, device administration or notification access.

## Privacy and data flows

- **On the device only.** The bytes of chosen files, their digests and scan results. For a chosen file that starts like a ZIP, an APK included, a private copy in the app's cache while its signature is checked and the files inside are listed, deleted when the check ends. The names, digests and results of the files inside stay in memory. The screen's saved state keeps only that an APK was checked and the verdict and coverage of the files inside, never a name, digest or signer read from the file. Update status and preferences. During a check of installed apps, the list of packages with their versions, APK paths, signing certificates, requested permissions and the kinds of service and receiver they declare, the digests and the results, all in memory. Consent to that check, kept as one number. None of these are backed up or transferred.
- **To the update host.** In a configured build only: HTTPS GET requests for TUF metadata and the targets that a catalog names. There is no request body, cookie or identifier; requests name only files of the public repository. The host learns each request's IP address and time.
- **Disclosure.** Whether the Play Data safety form must declare collection depends on what the production host keeps, for example IP addresses in its access logs. That is a maintainer decision. A host that keeps no access logs is the simplest case.

## Licenses

| Component | License | Obligation and status |
|---|---|---|
| Project code | Apache-2.0 | `LICENSE`. |
| Échap indicator data | CC BY 4.0 | Attribution, license link and change notice in the app's credit text, `NOTICE` and `seed/provenance.json`. Met. |
| 64 Java and Kotlin modules on `releaseRuntimeClasspath`, including WorkManager, Room, androidx.startup, kotlinx-coroutines, Guava `listenablefuture` and apksig | Apache-2.0 (each POM, 2026-12-05) | A distribution must include the license text and any NOTICE contents. **Not yet in the APK.** |
| BouncyCastle `bcpkix`, `bcutil` and `bcprov` 1.86, in the JVM tests only | Bouncy Castle Licence, MIT-style (each POM) | Not distributed: the tests use them to make disposable certificates. |
| 90 Rust crates linked into `libtuf_bridge.so` | Permissive. See `docs/Update_Client_Decision.md`, "Licenses". | Notices for aws-lc, the BSD-3-Clause and ISC crates, and the Unicode data must ship. **Not yet in the APK.** |

Issue 14 generates the third-party notices from Gradle and Cargo metadata. A public release must wait for it.

## Certification

Formal certification needs an external assessor and is the maintainer's decision. This repository cannot provide it.

- [App Defense Alliance MASA](https://www.appdefensealliance.org/standards/masa) "builds on the OWASP MASVS and its companion testing guide". An Authorized Lab assesses the app, at a depth set by the assurance level, and a certification is valid for 365 days. The maintainer chooses the lab and the level.
- Other schemes, such as ioXt, likewise need the scheme's own process or an accredited lab.
- Before an assessment, the app needs at least the production update host and TUF keys, the third-party notices, a privacy policy, a signed release build and device results on the S26. All of these are open; `docs/Status.md` lists them.

## Open items

1. **Recents and screenshots.** The recents screen can show the last result to anyone who can open the phone. On Android 13 and later, `Activity.setRecentsScreenshotEnabled(false)` hides it from recents while users can still take screenshots; `FLAG_SECURE` blocks both. This is a product decision that matters for users whose phone someone else can access.
2. **`minSdk` 28** (MASVS-CODE-1).
3. **Gradle dependency locking and verification**, and a recurring vulnerability scan (issue 14).
4. **Third-party notices** in the APK (issue 14).
5. **Privacy policy and Play Data safety**, once the production host is chosen.
6. **A switch to turn automatic checks off** in a configured build. Today a user can only limit them to unmetered networks.
7. **Google Play declaration for the inventory channel.** Publishing that channel on Play needs an approved Permissions Declaration Form for `QUERY_ALL_PACKAGES`, which must explain why a less broad way to see apps cannot serve the app's core purpose. Play regards the list of installed apps as personal and sensitive information. The in-app notice and consent are in place, and Play's review decides whether they suffice. The list never leaves the phone; how the Data safety form treats it is the maintainer's to confirm. Which channels to publish, and where, is the maintainer's decision.
