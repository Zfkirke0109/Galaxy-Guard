# Rules

`rules.json` holds the project's declarative detection rules in the `ats-rules-v1` format (issue 10.2). The engine's `RuleSet` reads it on the phone and `tools/check_rules.py` reads it on the host and in CI. The shared vectors in `tests/rule-vectors` hold both readers to the same answers. The build copies `rules.json` into the APK, and the app checks each picked file against it (issue 10.4), as `tools/scan.py` does on the host. Since issue 10.5 the app checks installed apps against it too. A report names the revision it was checked against, and a rule set that cannot be read stops the scan with no verdict. A rule set is data that an allowlisted interpreter reads, never code. A matching rule only supplies evidence, and the engine's evidence table (`EvidencePolicy`) decides the verdict, so no rule can set one.

No reviewed production rules exist yet, so the shipped set is empty. Admitting a rule is a maintainer decision that needs reviewed, redistributable evidence.

## Checking a rule set

```bash
python3 tools/check_rules.py rules/rules.json
```

For each file it prints the format, revision and rule count, or the first problem found and its path in the set, never the value there. It exits 1 if it refuses any file.

## Format

The file is UTF-8 JSON without a byte-order mark, at most 1 MiB:

```json
{"format": "ats-rules-v1", "revision": 1, "rules": []}
```

`revision`, from 1 to 999,999,999, rises with every change. The reader refuses anything outside the format: null, fractions, exponents, signs, leading zeros, duplicate keys, unknown fields, lone surrogates, nesting deeper than 6, an array of more than 2,000 items, an object of more than 16 members and a string longer than 512 characters.

| Field | Value |
|---|---|
| `id` | Lowercase ASCII letters, digits, `.`, `_` and `-`, at most 96, unique in the set. With the version it forms the evidence ID, `id:vN`. |
| `version` | 1 to 999,999. Raise it whenever the rule changes. |
| `kind` | `exact-hash`, `release`, `signer`, `package-name`, `permission` or `manifest`. |
| `category` | `malware`, `surveillance-associated`, `pua`, or `known-good` for a release only. The project's test marker is not a rule. |
| `explanation` | Plain text shown to the person as written: printable ASCII, 1 to 512 characters, no space at either end. |
| `source`, `group` | Where the evidence comes from and its independence group: lowercase ASCII names of at most 64 characters. |
| `review` | Optional, on an `exact-hash` or `release` rule only: `reviewer`, `group`, `date` and `promotes`. Only `malware` and `surveillance-associated` can be promoted. |
| `expires` | Optional date. From 00:00 UTC that day the rule matches nothing. |
| `match` | The kind's predicates, compared exactly. |

Dates are `yyyy-mm-dd` from 2000 to 2099 and must exist.

| Kind | `match` | Matches |
|---|---|---|
| `exact-hash` | `sha256` | A file with that SHA-256. |
| `release` | `package`, `signers`, optional `min_version` and `max_version` | That package with a verified signature from exactly those current signers, 1 to 16 lowercase certificate SHA-256 digests, sorted and unique, and a version code in the range. |
| `signer` | `certificate` | A verified package whose current signers include that certificate. |
| `package-name` | `package` | A verified package with that name. |
| `permission` | `permission` | An APK that declares that permission. |
| `manifest` | `signal`: `accessibility-service`, `device-admin`, `notification-listener`, `input-method` or `vpn-service` | An APK that declares that kind of component, which the platform binds to through its system permission. |

## What each scan reads

| Scan | Decided as | Facts for the rules |
|---|---|---|
| A picked file | A file | Its SHA-256. |
| A picked APK whose signature verified | The release it declares | Its SHA-256, and the package name, exact current signers and version code that its signature covers, as apksig verified them on the bytes hashed. Its permissions and manifest are not read yet. |
| An installed app's base APK | The release that Android verified when it installed the app, if Android reports verified signers for a valid package name | Its SHA-256, that release, the permissions the app requests, and the manifest signals of every service and receiver it declares, enabled or not, because an app can enable its own components at any time. |
| An installed app's split | A file | Its SHA-256. A package's release and manifest are decided once, with its base APK. |
| `tools/scan.py` on the host | A file | Its SHA-256. |

A `permission` rule matches a permission the app requests in its manifest. A `manifest` signal is a service, or for `device-admin` a receiver, protected by the system permission through which Android binds that kind of component, such as `android.permission.BIND_ACCESSIBILITY_SERVICE`; the same permission on another kind of component is not the signal. A check of installed apps decides every package as of the time the check started, so a rule that expires during the check applies to the whole check.

Only `exact-hash` and `release` evidence can reach high confidence, and only with a promoting review from an independence group other than the source's. Signer, package-name, permission and manifest rules are review signals: a permission or a package name alone never reaches high confidence. Facts a scan did not read match nothing, so a permission rule never matches a file that is not an APK.

## Vectors

Each vector in `tests/rule-vectors/valid` and `tests/rule-vectors/invalid` has a `.txt` beside it. For a valid set it holds each rule's canonical summary line, and for an invalid one the exact message that refuses it. A vector holding bytes that no text file in the repository may hold, such as a byte-order mark or invalid UTF-8, is a `.bin`, which the text hygiene check does not read. A change to the format changes both readers and their vectors in the same commit.

## Decision vectors

Each rule set in `tests/decision-vectors` has a `.txt` beside it. It lists cases, each a `case` line naming a fixture, whether the database lists it and the time in milliseconds since the epoch, followed by the report expected for that case, written by hand: the verdict, the flags and the rule set's revision, then one line for each piece of evidence in the report's order, with its review, whether that review confirmed it, and the rule's explanation. The engine's `ScanReportTest` and `tests/test_reference.py` decide every case and must print those lines exactly, so the phone and the host scanner cannot drift apart on order, expiry, disagreement or confirmation. A change to how a report is decided changes both scanners and these vectors in the same commit.
