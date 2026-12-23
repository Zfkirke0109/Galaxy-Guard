#!/usr/bin/env python3
"""Issue 14.8: are the release documents complete?

Names every [MAINTAINER: ...] placeholder that is still open, and whatever in the documents no longer fits the
repository: a missing document, a link or a named file that is not there, a command with an option that its tool does not
have, and a changelog that does not start with the app's version. Exits with 1 until nothing is left.

    python3 tools/check_release_docs.py
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DOCUMENTS = ("SECURITY.md", "CHANGELOG.md", "docs/Privacy_Policy.md", "docs/Incident_Runbook.md", "docs/Release_Checklist.md")
PLACEHOLDER = re.compile(r"\[MAINTAINER:\s*([^\]]*)")
LINK = re.compile(r"\]\((?!https?://|#)([^)#\s]+)")
NAMED = re.compile(r"`((?:[\w.-]+/)+[\w.-]+\.(?:py|md|json|toml|kts|yml|txt))`")
COMMAND = re.compile(r"(?m)^ *(?:python3|\S+/python) (\S+\.py)(.*)$")


def open_placeholders(root):
    """What only the maintainer can supply and has not yet: (document, line, what)."""
    return [(path, number, found.strip()) for path in DOCUMENTS if (root / path).is_file()
            for number, line in enumerate((root / path).read_text("utf-8").splitlines(), 1) for found in PLACEHOLDER.findall(line)]


def problems(root):
    """What in the documents does not fit the repository at root."""
    found = []
    for path in DOCUMENTS:
        if not (root / path).is_file():
            found.append(f"{path} is missing")
            continue
        text = (root / path).read_text("utf-8")
        found += [f"{path} links to {link}, which is not there" for link in LINK.findall(text) if not (root / path).parent.joinpath(link).exists()]
        commands = COMMAND.findall(text)
        named = sorted({*NAMED.findall(text), *(script for script, _ in commands)})
        found += [f"{path} names {name}, which is not there" for name in named if not (root / name).exists()]
        for script, arguments in commands:
            if (root / script).is_file():
                source = (root / script).read_text("utf-8")
                found += [f"{path} gives {script} the option {option}, which it does not have"
                          for option in re.findall(r"(?<!\S)--[\w-]+", arguments) if f'"{option}"' not in source]
    version = re.search(r'versionName = "([^"]+)"', (root / "app/build.gradle.kts").read_text("utf-8"))[1]
    if (root / "CHANGELOG.md").is_file():
        first = re.search(r"(?m)^## (\S+)", (root / "CHANGELOG.md").read_text("utf-8"))
        if not first or first[1] != version:
            found.append(f"CHANGELOG.md does not start with {version}, the version in app/build.gradle.kts")
    return found


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=ROOT, help="the repository to read")
    options = parser.parse_args(arguments)
    missing, wrong = open_placeholders(options.root), problems(options.root)
    for path, line, what in missing:
        print(f"{path}:{line}: the maintainer has to supply: {what}", file=sys.stderr)
    for problem in wrong:
        print(problem, file=sys.stderr)
    if missing or wrong:
        print(f"{len(missing)} open, {len(wrong)} wrong", file=sys.stderr)
        return 1
    print("the release documents are complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
