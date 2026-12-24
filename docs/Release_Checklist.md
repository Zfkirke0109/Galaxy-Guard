# Release checklist

For the maintainer. Everything that can be prepared without your keys, accounts and addresses is in the repository. The rest is yours, and is marked MAINTAINER here and in the documents that a release needs. No step here has been done for a real release yet.

## Decide once

| What | Why |
|---|---|
| The name of the app and of its publisher | "Galaxy" is a trademark of Samsung. The app is called "Android Threat Scanner" until you decide. |
| Where to publish: Google Play, another store, or the APK itself | It decides which channel can go where, and who holds the signing key. |
| The app's signing key, and who has access to it | It cannot be replaced freely later (`docs/Incident_Runbook.md`, section 3). |
| The app's icon | It has none yet, so Android shows a default one. |
| Whether 32-bit phones matter | The app holds its update library for 64-bit phones only, and Android refuses to install it on a phone that has no 64-bit ABI (`docs/Update_Client_Decision.md`). |
| What a phone does whose clock once ran ahead | If an update check ran in that time, the phone takes no update until the real time has caught up, or until its owner clears the app's storage. This matters once there is an update server (`docs/Update_Client_Decision.md`, open items). |
| The update server, its address, and the keys that sign the updates | `docs/Daily_Updates.md`, section 4. Without them, a release scans with the data that comes with it. |
| The contacts in `SECURITY.md`, `docs/Privacy_Policy.md` and `docs/Incident_Runbook.md` | People have to reach you. |

**Three identities.** Never let one stand in for another.

| | Local | Staging | Production |
|---|---|---|---|
| App signing key | The debug key that Android's tools make, or the rehearsal's own, which it deletes | A key of its own | [MAINTAINER: the SHA-256 of the production certificate, and where the key is kept] |
| Update keys and first root.json | Made by `sign_feed.py keys`, then deleted | Its own keys, with the same roles and thresholds as production | 2 of 3 root keys offline, and the others in a signing service, as proposed |
| Update server | None, or a test server on the same machine | An address of its own | [MAINTAINER: the https address] |
| Who can install it | You | Your testers | Everyone |

A phone treats an app signed with another key as a stranger, so remove the staging app before installing the production one. Removing it deletes that app's data.

**Google Play signs for you.** A new app on Google Play has to use Play App Signing. You sign what you upload, and Google signs what people get. So the comparison below covers what you upload, and not the file on a phone. If the app is to have the same signing key in several places, give Google your key when you set this up. Nothing here has tried an app bundle, the format that Google Play builds APKs from. [Sign your app](https://developer.android.com/studio/publish/app-signing)

**Android developer verification.** Android is starting to ask that every app comes from a verified developer, with its package name and signing key registered. Since September 30, 2026 that applies in Brazil, Indonesia, Singapore and Thailand to installations from several stores, among them Google Play and Samsung's Galaxy Store. Google says that it will apply worldwide to all apps on certified devices in 2027. Installing with ADB stays as it is. An app published only outside Google Play needs an Android Developer Console account. [Google's guide](https://developer.android.com/developer-verification/guides), read on 2026-12-23.

## Before each release

1. **Choose the commit.** Take the updates of libraries and build tools first, each in a commit of its own. `lintDebug` names most of the newer versions, and `docs/Android_and_Release.md` has the steps, under "Reproduce Android builds". Then raise `versionCode` and `versionName` in `app/build.gradle.kts`, and start `CHANGELOG.md` with that version.
2. **Name the update path in the commit**, if the release has one: `updateRepository=` with the https address and `updateRoot=` with the path of the first root.json, both in `gradle.properties`. A value given on Gradle's command line would make an APK that the commit does not explain, and the check in step 6 refuses it. Debug builds do not read `gradle.properties` for this, so the tests in step 4 still run without a server.
3. **Close what is open.** This names every placeholder that is left, and whatever in the documents no longer fits:

   ```sh
   python3 tools/check_release_docs.py
   ```

   Read `docs/Security_and_Compliance.md` again, with its open items.
4. **Run all checks at that commit.** `docs/Android_and_Release.md` has the commands, under "Reproduce Android builds". Look at the results of the workflows too, the emulators included, and at the weekly scan for known vulnerabilities:

   ```sh
   python3 tools/verify.py
   python3 tools/osv_scan.py
   ```

5. **Try it on the phone**, with its owner's permission. The first command reads five facts and changes nothing. The second installs the debug app and its tests over an older debug build, and keeps their data:

   ```sh
   python3 tools/device_check.py --fields-only
   python3 tools/device_check.py --channel base
   ```

   Then go through the steps that `docs/Status.md` lists for a device, with TalkBack too. Keep the records.
6. **Rehearse the release.** This builds the commit twice, in two separate places, and compares the APKs byte for byte. It checks them against the permissions, components and files that a release may have, and signs one set with a key that it makes and deletes:

   ```sh
   python3 tools/release_rehearsal.py --work NEW_DIRECTORY
   ```

7. **Rehearse a correction** (`docs/Incident_Runbook.md`, section 1), with the Python packages that step 4 installed:

   ```sh
   build/python-tuf/bin/python tools/withdrawal_drill.py --work NEW_DIRECTORY
   ```

8. **Check what you say.** State only what was measured. No accuracy has been measured, so none may be claimed (`docs/Detection_and_Accuracy.md`).

## Build, sign and check

1. Start the workflow "Release candidate" by hand on a branch or tag that points at the chosen commit. GitHub offers its button only once the workflow is on the default branch. Two machines build the APKs and a third compares them. Download `release-candidate-unsigned`: the two APKs, `bom.cdx.json` and `SHA256SUMS`.
2. Check the digests, and compare them with the rehearsal's record. The same commit should give the same digests. If it does not, find out why before you go on.

   ```sh
   sha256sum --check SHA256SUMS
   ```

3. Sign on the machine that holds the key. `apksigner` asks for the password itself. The three options keep the APK as it was compared, with nothing but a signature added:

   ```sh
   apksigner sign --ks KEYSTORE --v1-signing-enabled false --v4-signing-enabled false --alignment-preserved true --out android-threat-scanner-VERSION.apk app-base-release-unsigned.apk
   ```

4. Check the signed file. The certificate's SHA-256 must be the one in the table above, "Verified using v3 scheme" must be true, and the contract must hold:

   ```sh
   apksigner verify --verbose --print-certs android-threat-scanner-VERSION.apk
   python3 tools/check_release_apk.py --channel base android-threat-scanner-VERSION.apk
   ```

5. Do it all with the staging identity first. Install that APK on the phone, run an update from the staging server, and rehearse a correction there with a harmless file.

## Publish

1. **The source:** a signed tag on the commit.
2. **The files:** the signed APK, its SHA-256, `bom.cdx.json`, and the new part of `CHANGELOG.md`. The licenses of what is inside are in the app and in `third_party/NOTICES.txt`.
3. **The privacy policy** at its public address, the same text as in the app.
4. **On Google Play:** the policy's address and the Data safety form, which have to agree with each other. The inventory channel also needs an approved Permissions Declaration Form for `QUERY_ALL_PACKAGES`. [Google Play's rules on user data](https://support.google.com/googleplay/android-developer/answer/10144311)
5. **The updates:** data first, then the signed metadata, and the timestamp last. `sign_feed.py publish` writes them in that order; copy them to the server in that order too.

## Afterwards

- Install the published file on the phone, as a user would, and check both harmless files in `fixtures/`.
- Keep the records together: the rehearsal's, the drill's, the phone's, the digests, and who approved what and when.
- Watch the weekly scan and the contacts. When something is wrong, use `docs/Incident_Runbook.md`.
- A certification, such as App Defense Alliance MASA, needs an authorized lab. Nothing in this list replaces it.
