# Security policy

## Versions that get fixes

No version has been released yet. Until the first release, only the newest commit gets fixes. After it, only the newest release does.

## Report a vulnerability

Please do not open a public issue or pull request for a vulnerability. On this repository's page, open **Security**, then **Advisories**, and choose **Report a vulnerability**. GitHub shows that report to you and the maintainers only.

[MAINTAINER: turn on private vulnerability reporting under Settings, Advanced Security, or name another private contact here]

Please include:

- the version or commit, and the channel (base or inventory);
- the phone's model and Android version, if a phone is involved;
- the steps, and what an attacker gains.

Never send malware. If a file is needed to show the problem, send its SHA-256 and say how to build a harmless file that has the same effect. Leave out personal data, such as the list of apps on a phone.

## What counts

The app, its update client, the publisher's tools and this repository's workflows are in scope. For example:

- a file, archive, installed app or signed update that makes the app run code, crash, hang or fill the storage;
- a result that claims more than was checked, such as "no known match" for a listed file or for a file that was not read to its end;
- update data that becomes active although it is unsigned, expired or older than the data in use;
- anything that leaves the phone without the user sending it;
- another app that reads this app's data or makes it act;
- a build or workflow step that lets someone else change what is built.

These are not vulnerabilities, but we still want to hear about the first one:

- A wrong record in the data: a harmless file that is listed, or a harmful one that is not. [MAINTAINER: where people send false positives and other corrections]
- A protection that `docs/Security_and_Compliance.md` already lists as not implemented, such as root detection.
- An attack that works only on a phone whose owner unlocked the bootloader or gave another app root access.

## What happens next

[MAINTAINER: who reads the reports, and how soon they answer]

The maintainers confirm the problem, fix it, release the fix, and only then describe it in public. `docs/Incident_Runbook.md` has the steps. The advisory names you if you want it to.
