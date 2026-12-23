#!/usr/bin/env python3
"""Issue 14.7: known vulnerabilities in the pinned dependencies, asked of OSV (https://osv.dev).

The weekly workflow runs this. It sends OSV the public names and versions that the lockfiles hold, and nothing else. An
advisory passes only when third_party/advisories.json answers it, with a reason and the day by which someone has to
look again. The id "*" answers for a whole Gradle module, such as the old libraries that the Android Gradle plugin
brings. It holds only while the module is not in the app, and never for a malicious package (MAL-...). When OSV cannot
be asked, the scan fails: silence is not a clean result.

    python3 tools/osv_scan.py
"""
import argparse
import json
import re
import sys
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import third_party  # noqa: E402

URL = "https://api.osv.dev/v1/querybatch"
BATCH = 1000  # Questions in one call. OSV's documentation names no limit.
ROUNDS = 100
MAX_REPLY = 32 * 1024 * 1024  # OSV's own limit over HTTP/1.1
GRADLE_LOCKS = ("buildscript-gradle.lockfile", "app/gradle.lockfile", "engine/gradle.lockfile", "update/gradle.lockfile")
CARGO_LOCK = "native/tuf-bridge/Cargo.lock"
REQUIREMENTS = "publisher/release/requirements.txt"
SHIPS = "app/gradle.lockfile, ships in the app"
ANSWERS = "third_party/advisories.json"
SCHEMA = "ats-advisories-v1"
LONGEST = timedelta(days=365)
REQUIREMENT = re.compile(r"([A-Za-z0-9._-]+)==([0-9A-Za-z.!+-]+)(?: +--hash=sha256:[0-9a-f]{64})+")


def packages(root):
    """{(ecosystem, name, version): the files that pin it} for everything the build, the app and the publisher use."""
    found = {}

    def add(ecosystem, name, version, place):
        found.setdefault((ecosystem, name, version), []).append(place)

    def read(path):
        return (root / path).read_text(encoding="utf-8")

    for path in GRADLE_LOCKS:
        for module, configurations in third_party.locked_modules(read(path)).items():
            if module == "empty":
                continue
            group, name, version = third_party.coordinates(module)
            add("Maven", f"{group}:{name}", version, SHIPS if configurations.intersection(third_party.RELEASE_CLASSPATHS) else path)
    for name, version in third_party.locked_crates(read(CARGO_LOCK)):
        add("crates.io", name, version, f"{CARGO_LOCK}, may ship in the app")
    for line in re.sub(r"(?m)^#.*\n", "", read(REQUIREMENTS)).replace("\\\n", " ").splitlines():
        requirement = REQUIREMENT.fullmatch(line.strip())
        if not requirement:
            raise ValueError(f"{REQUIREMENTS} pins nothing with {line[:80]!r}")
        add("PyPI", *requirement.groups(), REQUIREMENTS)
    return found


def read_answers(root, today):
    """{(ecosystem, name, advisory): (reason, last day)} from third_party/advisories.json."""
    document = json.loads((root / ANSWERS).read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.keys() != {"schema", "answers"} or document["schema"] != SCHEMA:
        raise ValueError(f"{ANSWERS} is not a {SCHEMA} document")
    answers = {}
    for entry in document["answers"]:
        if not isinstance(entry, dict) or entry.keys() != {"id", "package", "reason", "expires"} or not all(isinstance(value, str) and value.strip() for value in entry.values()):
            raise ValueError(f"{ANSWERS}: an answer needs an id, a package, a reason and an expiry date, and nothing else: {str(entry)[:120]}")
        ecosystem, _, name = entry["package"].partition(":")
        key = ecosystem, name, entry["id"]
        try:
            expires = date.fromisoformat(entry["expires"])
        except ValueError:
            raise ValueError(f"{ANSWERS}: the answer to {entry['id']} has no date in {entry['expires']!r}") from None
        if entry["id"] == "*" and ecosystem != "Maven":
            raise ValueError(f"{ANSWERS}: only a Gradle module can have one answer for all its advisories, not {entry['package']}")
        if key in answers:
            raise ValueError(f"{ANSWERS} answers {entry['id']} for {entry['package']} twice")
        if expires > today + LONGEST:
            raise ValueError(f"{ANSWERS}: the answer to {entry['id']} holds for more than a year")
        answers[key] = entry["reason"], expires
    return answers


def post(body):
    request = urllib.request.Request(URL, json.dumps(body).encode(), {"Content-Type": "application/json", "User-Agent": "android-threat-scanner"})
    with urllib.request.urlopen(request, timeout=60) as reply:
        data = reply.read(MAX_REPLY + 1)
    if len(data) > MAX_REPLY:
        raise ValueError("the reply is too large")
    return json.loads(data)


def advisories(wanted):
    """{package: the names of its advisories}, from every page of OSV's results."""
    found = {package: set() for package in wanted}
    questions = [(package, None) for package in wanted]
    for _ in range(ROUNDS):
        if not questions:
            return found
        batch, questions = questions[:BATCH], questions[BATCH:]
        results = post({"queries": [{"package": {"ecosystem": ecosystem, "name": name}, "version": version, **({"page_token": token} if token else {})}
                                    for (ecosystem, name, version), token in batch]})["results"]
        if len(results) != len(batch):
            raise ValueError("the results do not match the questions")
        for (package, _), result in zip(batch, results):
            names = [vulnerability["id"] for vulnerability in result.get("vulns", [])]
            if not all(re.fullmatch(r"[A-Za-z0-9._:-]{1,100}", name) for name in names):
                raise ValueError("an advisory's name is not one")
            found[package].update(names)
            if result.get("next_page_token"):
                questions.append((package, result["next_page_token"]))
    raise ValueError("the results do not end")


def main(arguments=None, root=ROOT):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--today", type=date.fromisoformat, default=datetime.now(timezone.utc).date(), help=argparse.SUPPRESS)
    today = parser.parse_args(arguments).today
    try:
        pinned, answers = packages(root), read_answers(root, today)
    except (OSError, ValueError, TypeError, third_party.LicenseError) as problem:
        print(f"could not read what is pinned or answered: {problem}", file=sys.stderr)
        return 1
    try:
        found = advisories(sorted(pinned))
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as problem:
        print(f"could not ask OSV, so nothing is known: {type(problem).__name__}: {problem}", file=sys.stderr)
        return 1
    unanswered, known, needed = 0, set(), set()
    for (ecosystem, name, version), names in found.items():
        known |= names
        places, by_answer = pinned[ecosystem, name, version], {}
        for advisory in sorted(names):
            whole = (ecosystem, name, advisory) not in answers and SHIPS not in places and not advisory.startswith("MAL-")
            by_answer.setdefault((ecosystem, name, "*" if whole and (ecosystem, name, "*") in answers else advisory), []).append(advisory)
        for key, covered in by_answer.items():
            reason, expires = answers.get(key, (None, None))
            needed.add(key)
            where = f"{', '.join(covered)} in {ecosystem} {name} {version} ({'; '.join(places)})"
            if reason and expires >= today:
                print(f"answered until {expires}: {where}: {reason}")
            else:
                unanswered += len(covered)
                print(f"{'ANSWER EXPIRED' if reason else 'NOT ANSWERED'}: {where}: https://osv.dev/vulnerability/{covered[0]}")
    for ecosystem, name, advisory in sorted(answers.keys() - needed):
        print(f"no longer needed in {ANSWERS}: {advisory} for {ecosystem}:{name}")
    print(f"{len(pinned)} pinned dependencies, {len(known)} known advisories, {unanswered} without an answer that still holds")
    return 1 if unanswered else 0


if __name__ == "__main__":
    sys.exit(main())
