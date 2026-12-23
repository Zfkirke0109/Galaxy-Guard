# Privacy policy of Android Threat Scanner

[MAINTAINER: remove this line when every other marked part is filled in. Until then, this policy is a draft and not in force.]

- Publisher: [MAINTAINER: the name of the person or company that publishes the app, as the store listing shows it]
- Questions about privacy: [MAINTAINER: an email address or web form as the contact for privacy questions]
- In force since: [MAINTAINER: the date]

## In short

The app checks files and apps on your phone. What it reads stays on your phone. The app has no account, no advertising, no analytics and no tracking, and it uploads nothing. A result leaves your phone only if you share a report yourself. If your version downloads updates, the update server sees your IP address, as any website does.

## What the app reads

Files you choose. The app reads the content of a file you choose. For a folder you choose, it reads the names, types, sizes and content of the files in it, and when each was last changed. If a file starts like a ZIP archive, as every Android app file (APK) does, the app makes a private copy while it checks the signature and the files inside. It deletes the copy when the check ends, or at its next start if the check was cut short.

Installed apps, only after you agree. Before the first check of installed apps, the app says what it reads and asks you. It then reads the list of apps installed for you and, for each one, the version, the time of its last update, the signing certificates, the permissions the app requests, the services and receivers it declares, and its APK files. The base version of the app sees only the apps that Android shows it. The inventory version has a permission (QUERY_ALL_PACKAGES) to see all of them. Such a check runs only when you start it.

The app reads nothing else. It does not ask for your location, contacts, messages, photos, camera or microphone.

## What the app does with it

It calculates a fingerprint (SHA-256) of each file and compares it, on your phone, with a list of known files. It compares app files and installed apps with the rules that come with the app. The times only show whether a file or an app changed while it was checked. Then it shows you the result. It uses what it reads for nothing else.

## What stays on your phone, and for how long

- Results, file names, folder names and app names stay in the app's memory. They are gone when you start another check or when the app ends.
- So that the screen can come back after a pause, Android may hold a short summary for the app until you close it: for a file its fingerprint, its size and the result, for a folder the result and the counts, and for installed apps only that a check was running. It never holds a name.
- The app's settings are kept: that you agreed to the check of installed apps, and whether updates may use mobile data.
- In a version with updates, the times and results of the update checks are kept, with the downloaded list of known files.

All of this is in the app's own storage, which other apps cannot read. It is left out of cloud backup and of transfers to a new phone.

## What leaves your phone

A report, only if you send it. If you think a result is wrong, the app can write a report. You see the whole text first. It leaves your phone only when you tap Share and pick the app that receives it. Names are left out unless you turn them on. The app that receives the report has its own privacy policy.

Update downloads, only in a version with an update address. The app then downloads signed lists about once a day and when you tap "Update now". A request says which public file it wants and carries the fixed text "ThreatScannerUpdate/1". It says nothing about you, your phone, your files, your apps or your results. As with every internet connection, the server sees your IP address and the time.
[MAINTAINER: the address of the update server, who runs it, what it logs, how long the logs are kept, and who can read them]

## Who gets data from the app

Nobody, apart from the two cases above. The app contains no code from others that collects data. It sells nothing and shares nothing.

## Security

Updates are downloaded over an encrypted connection (HTTPS), and the app uses them only if their signature is valid. If you find a security problem, please report it as the file SECURITY.md in the app's public source code describes.

## Your choices

- You choose each file and folder, and you can stop every check.
- You can answer "Not now" to the check of installed apps. The app then reads nothing about them.
- You can limit update checks to networks without a data charge, such as Wi-Fi.
- To delete everything that the app keeps, uninstall it, or open Android's settings for the app and choose Storage, then Clear storage. The publisher holds nothing about you that could be deleted, unless this policy says above that the update server keeps logs.

## Changes to this policy

A changed policy comes with a new version of the app, and is published at [MAINTAINER: the public address of this policy]. The date at the top says since when it is in force.

[MAINTAINER: anything else that the law requires where you publish, such as the legal basis for the update server's logs and the authority to complain to under the GDPR. Ask someone who knows that law.]
