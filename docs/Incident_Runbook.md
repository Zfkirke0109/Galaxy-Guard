# Incident runbook

For the maintainers, when something that was published is wrong or no longer safe. Read it once before the first release. The drill in section 1 can be run at any time, and publishes nothing.

| Role | Who |
|---|---|
| Decides, and keeps the record | [MAINTAINER: the incident owner, and how to reach them at any hour] |
| Checks each decision that touches a key, and stands in for the owner | [MAINTAINER: a second maintainer] |
| Hold the root keys of the updates | [MAINTAINER: the root key holders, and how many of them must sign] |
| Runs the update server | [MAINTAINER: who, and how to reach them] |

**Always.** Write the times down as they happen. Keep what you find, and change nothing that you may need as evidence. Never publish an older version of anything to undo a mistake: phones refuse it. Every correction is a newer version. Say in public only what is confirmed.

**Before you need it.** The commands that begin with `build/python-tuf/bin/python` use Python packages that `docs/Android_and_Release.md` installs, under "Reproduce Android builds".

## 1. A record in the indicator data is wrong

A harmless file is listed, or a source has withdrawn a record. Every phone that has the data says "Review this file." about it until it gets a correction.

1. **Freeze.** Publish no new generation except the correction. The daily workflow only builds candidates, so it can go on. Keep signing the current data again, because its signatures expire (section 5).
2. **Confirm.** See which source lists the digest. Nobody needs the file for this:

   ```sh
   python3 tools/scan.py --lookup DIGEST
   ```

3. **Withdraw.** Add `{source, sha256, reason, reviewer, time}` to `publisher/withdrawals.json`. Someone other than the author reviews it. Tell the source as well.
4. **Build the correction** from the revision that is published now, so that it changes nothing else. `PROMOTED` is the directory of the published candidate, and `N` is one more than the published generation:

   ```sh
   python3 publisher/build_feed.py --revision REVISION --promoted PROMOTED --out correction
   python3 publisher/release/build_catalog.py --generation N --candidate correction --out correction-bundle
   ```

   In the file diff.json there, `removed` and `withdrawn` must name that digest and nothing else, and `added` must be empty.
5. **Publish it:**

   ```sh
   build/python-tuf/bin/python publisher/release/sign_feed.py publish --keys KEYS --repo REPOSITORY --bundle correction-bundle
   ```

6. **Check it as a stranger would.** On a phone that had the mistake, tap "Update now" and check the file again. The app says "No known match" and "A source withdrew a record that matched. It is no longer counted." It says so for a file that is checked by itself. A check of a folder, an archive or installed apps counts such a file as one without a match.
7. **Put the bundled data right.** A version of the app that gets no updates keeps the mistake until a new version is released. Build the seed again from the correction, and release (`docs/Release_Checklist.md`).
8. **Say so** in `CHANGELOG.md`, and to whoever reported it.

**Practise it.** This runs the same steps with keys that it makes and deletes. It lists one harmless text by mistake, withdraws it, offers the mistake again, and shows what the app does each time.

```sh
build/python-tuf/bin/python tools/withdrawal_drill.py --work NEW_DIRECTORY
```

## 2. A signing key of the updates is lost or exposed

The keys and their roles are in `docs/Daily_Updates.md`, section 4. The specification has the rules: [TUF, section 6.1](https://theupdateframework.github.io/specification/latest/#key-management-and-migration).

- **Timestamp, snapshot or targets key.** The root key holders sign a new root.json that names a new key for the role. Then sign the current data again with the new key and publish. Until then, someone who has the timestamp and snapshot keys and controls the server can hold phones back on old data. Someone who has the targets key as well can give them data of their own. Then section 1 applies too: compare what was published with what was reviewed.
- **One root key, while enough others are safe.** They sign a new root.json that replaces it. It needs the signatures that the old root asks for and those that the new one asks for. Phones follow such changes one after another, however old their data is.
- **So many root keys that the rest cannot reach the threshold.** Phones cannot be moved to new keys by an update. Release a new version of the app with a new first root.json, and tell people to install it. Its version number must be higher than any that the old keys signed, because the app starts from the newest root.json that it has verified (`anchor` in `native/tuf-bridge/src/lib.rs`). Until people install it, their data stays as it is, and the app says that no update check has succeeded. This has not been tried.

`publisher/release/sign_feed.py` has no command that replaces a key. Once the new root.json is in the repository, it signs only with the keys that this one names, and refuses others. The app's client accepts a replacement that follows the rules, and refuses one that does not (`docs/Update_Client_Decision.md`, the root_rotation steps). [MAINTAINER: rehearse a key replacement with your signing service on a staging server before the first release, and write its commands here]

## 3. The app's signing key is lost or exposed

This is not one of the update keys. Android installs an update of the app only if it is signed with the same key, or with a new key that the old one has approved.

- **Exposed.** Someone can sign a false app that Android accepts as an update. Stop using the key. If Google Play holds it, ask Play for a key upgrade. If you hold it yourself, `apksigner rotate` lets the old key approve a new one, and `--rotation-min-sdk-version 28` makes Android 9 and later use it. An approval by an exposed key proves little to others, so publish the new certificate's SHA-256 where people already trust you, and have the second maintainer confirm it.
- **Lost.** If you hold the key yourself, the app can never be updated again. It needs a new application ID, and everyone has to install it anew. If you use Play App Signing and lost only the upload key, Play can reset that.

[Sign your app](https://developer.android.com/studio/publish/app-signing) · [apksigner](https://developer.android.com/tools/apksigner). The key also has to be registered for [Android developer verification](https://developer.android.com/developer-verification/guides); register a replacement there too.

## 4. A vulnerability in the app or in something it contains

A report arrives as `SECURITY.md` describes, or the weekly scan (`tools/osv_scan.py`) fails.

1. Answer the reporter. Confirm the problem with harmless files. Keep it private until a fix is out.
2. Decide what it lets an attacker do, in which versions, and whether it is being used.
3. If a dependency is affected, move to the fixed version, and write the locks and digests again (`docs/Android_and_Release.md`). If the vulnerable part cannot be reached in this app, say why in `third_party/advisories.json`, with a date on which someone has to look again. The id `*` answers for a whole Gradle module, and holds only while that module is not in the app.
4. Write a test that shows the problem, fix it, and release (`docs/Release_Checklist.md`).
5. Publish the advisory with the fixed version, and name the reporter if they want it.

If updates themselves are dangerous, take the update server off the network. Phones then keep the data that they have and go on scanning.

## 5. The update server is down, or its signatures have expired

Nothing is lost. Phones go on scanning with the data they have. After 72 hours the app says "No verified update check in over 72 hours." An expired signature is refused, even if the data has not changed. As proposed, a timestamp lives for 48 hours, a snapshot for 7 days and the targets for 30 days, so the data has to be signed again before that:

```sh
build/python-tuf/bin/python publisher/release/sign_feed.py refresh --keys KEYS --repo REPOSITORY
```

That signs the snapshot and the timestamp. When the targets are about to expire, publish the bundle that is published now once more. Its generation and its content stay the same, and it gets new signatures:

```sh
build/python-tuf/bin/python publisher/release/sign_feed.py publish --keys KEYS --repo REPOSITORY --bundle PUBLISHED_BUNDLE
```

A root.json that is about to expire needs its key holders. Once it has expired, `sign_feed.py` refuses to sign, because no phone would accept the result.

## 6. Personal data may have been exposed

The app sends nothing about its users. What can exist elsewhere: the update server's logs, with IP addresses and times, and reports that people sent. Take what was exposed off the network, find out whose data it was and since when, and ask someone who knows the law. Some laws set deadlines of a few days. [MAINTAINER: which authority to tell, and within what time, where you publish]

## Record

Keep one file for each incident, with times in UTC:

| What | When | How you know |
|---|---|---|
| It began | | |
| It was detected, and by whom | | |
| It was confirmed, and what it affects | | |
| The correction was reviewed, and by whom | | |
| The correction was published | | |
| It was seen to work on a phone | | |
| Most phones have it | | The app reports nothing, so this can only be estimated, for example from how often the server was asked for the new files. |

Then write down what would have caught it earlier, and make one change that does.
