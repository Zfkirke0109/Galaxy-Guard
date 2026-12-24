# Changelog

Versions of the app, newest first. The indicator data has its own versions, called generations, and the app shows which one it uses.

## 0.1.0-dev (not released)

What the app can do so far. Nothing has been released, and no accuracy is claimed. It needs Android 9 or later on a 64-bit phone.

- **Files.** Checks a file you choose against 3,228 exact SHA-256 indicators of surveillance apps from Échap, on the phone. A result says what was checked, against which data, and when a file was not read to its end.
- **APK files.** Names who signed an APK you choose, as Android would verify it.
- **Archives and folders.** Checks the files inside a ZIP or APK, and the files in a folder you choose, within fixed limits. It lists what it could not check and why.
- **Installed apps.** Checks the APK files of installed apps, after you agree. The base channel checks the apps that Android shows it. The inventory channel asks for `QUERY_ALL_PACKAGES` and checks every app of the user.
- **Details and reports.** Shows the evidence behind a result, opens Android's App Info for an app, and previews a false-positive report that leaves the phone only if you share it. It also says when a source has withdrawn its record of a file you check.
- **Updates.** Downloads signed indicator data once a day and on request, if a build is given an update address. No published address exists yet, so builds use the data that comes with them.
- **Notices.** Shows the licenses of the open-source software in the app, and the privacy policy.

Known limits are in `docs/Status.md` and `docs/Security_and_Compliance.md`.
