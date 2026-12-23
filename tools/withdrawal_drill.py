#!/usr/bin/env python3
"""Issue 14.6: rehearse the correction of a wrong finding, from the publisher's commands to what the app says.

1. The shipped list and the digest of one harmless file become a signed generation. The app's client installs it, and
   the file matches.
2. A reviewed withdrawal goes through the same commands into the next generation. Once the client has that one, the file
   no longer matches, and the result says why.
3. The generation with the mistake is offered again. The publish command refuses it, and when it is signed all the same,
   the client refuses it.

The publisher's half runs the publisher's own commands, with keys that are made for the drill and deleted before the
client's half starts. The client's half is a test of the app's own classes, SignedUpdateRoundTripTest, over HTTPS on this
machine. Nothing is published. The record keeps how long each step took here. That leaves out what takes longest in a
real correction: a person's review, the signing itself, and each phone's daily check.

    python3 tools/withdrawal_drill.py --work /tmp/drill

It needs the packages of publisher/release/requirements.txt and everything the app's unit tests need.
"""
import argparse
import hashlib
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.release_rehearsal import Stop, run  # noqa: E402

SCHEMA = "ats-withdrawal-drill-v1"
TEST = "com.zfkirke0109.threatscanner.updates.SignedUpdateRoundTripTest.aWithdrawnRecordNoLongerMatchesAndDoesNotComeBack"
CANARY = "A harmless file for the withdrawal drill: listed by mistake, and then withdrawn.\n"
SHIPPED = 1  # The app installs its seed as generation 1.
STAMP = "%Y-%m-%dT%H:%M:%SZ"


def publisher_half(root, work, feed, sign_feed):
    """Runs the publisher's commands. Leaves in feed what a phone is offered after each of them, and returns the steps."""
    steps, repository, keys = [], work / "repository", work / "keys"
    signing = ("--keys", keys / "keys.json", "--repo", repository)

    def step(name, script, *arguments, refused=None):
        started = time.monotonic()
        try:
            run(sys.executable, root / "publisher" / script, *arguments, cwd=root)
        except Stop as failure:
            if not refused or refused not in str(failure):
                raise
        else:
            if refused:
                raise Stop("the publish command accepted a generation older than the published one")
        steps.append({"step": name, "seconds": round(time.monotonic() - started, 2)})

    now = datetime.now(timezone.utc)
    canary = hashlib.sha256(CANARY.encode("utf-8")).hexdigest()
    shipped = (root / "seed/echap.sha256").read_text("ascii").split()
    (feed / "canary.txt").write_bytes(CANARY.encode("utf-8"))
    upstream = work / "upstream.csv"
    upstream.write_text("SHA256,Package Name,Certificate,Version,App\n" + "".join(f"{digest},,,,\n" for digest in [*shipped, canary]), encoding="ascii")
    withdrawal = {"source": "echap", "sha256": canary, "reason": "Listed by mistake", "reviewer": "withdrawal-drill", "time": now.strftime(STAMP)}
    states = []
    try:
        step("keys", "release/sign_feed.py", "keys", keys)
        step("empty repository", "release/sign_feed.py", "init", *signing)
        shutil.copy(repository / "metadata/1.root.json", feed / "trusted_root.json")
        for name, generation, withdrawals, promoted, listed, wanted in (
            ("mistake", SHIPPED + 1, [], root / "seed", sorted([*shipped, canary]), "the shipped list and one more"),
            ("correction", SHIPPED + 2, [withdrawal], work / "mistake", shipped, "the shipped list"),
        ):
            reviewed = work / f"{name}-withdrawals.json"
            reviewed.write_text(json.dumps({"schema": 1, "withdrawals": withdrawals}), encoding="utf-8")
            # No upstream commit has this number: the data is the drill's own.
            step(f"{name}: candidate", "build_feed.py", "--revision", "0" * 40, "--csv", upstream, "--source-date", now.strftime(STAMP),
                 "--promoted", promoted, "--withdrawals", reviewed, "--out", work / name)
            diff = json.loads((work / name / "diff.json").read_text("utf-8"))
            steps[-1]["changes"] = {**{key: len(diff[key]) for key in ("added", "removed", "withdrawn")}, "review_required": diff["review_required"]}
            if (work / name / "echap.sha256").read_text("ascii").split() != listed:
                raise Stop(f"the {name} is not {wanted}")
            step(f"{name}: generation {generation}", "release/build_catalog.py", "--generation", generation, "--candidate", work / name, "--out", work / f"{name}-bundle")
            step(f"{name}: signed", "release/sign_feed.py", "publish", *signing, "--bundle", work / f"{name}-bundle")
            shutil.copytree(repository, feed / name)
            states.append({"name": name, "repository": name, "generation": generation})
        older = work / "mistake-bundle"
        step("again: refused by the publish command", "release/sign_feed.py", "publish", *signing, "--bundle", older, refused="cannot replace published generation")
        started = time.monotonic()
        files = {path.name: path.read_bytes() for path in older.iterdir()}
        sign_feed.publish(repository, files, sign_feed.Keyring.load(keys / "keys.json"), datetime.now(timezone.utc), allow_regression=True)
        steps.append({"step": "again: signed all the same", "seconds": round(time.monotonic() - started, 2)})
        shutil.copytree(repository, feed / "again")
        states.append({"name": "again", "repository": "again", "generation": SHIPPED + 1})
    finally:
        shutil.rmtree(keys, ignore_errors=True)
    (feed / "index.json").write_text(json.dumps({"schema": 1, "steps": states}, indent=2) + "\n", encoding="utf-8")
    return steps


def client_half(root, feed):
    """What the app's own client did with each state of the feed, as its test wrote it down."""
    run(root / "gradlew", "--no-daemon", "--console=plain", ":app:testBaseDebugUnitTest", "--tests", TEST, f"-PwithdrawalDrill={feed}", cwd=root)
    answers = feed / "client.json"
    if not answers.is_file():
        raise Stop("Gradle ended well, but the app's half did not run")
    return json.loads(answers.read_text("utf-8"))


def drill(root, work, sign_feed):
    if run("git", "-C", root, "rev-parse", "--show-prefix").strip():
        raise Stop("this folder is no checkout of its own, and the record has to name its commit")
    feed = work / "feed"
    feed.mkdir()
    record = {
        "schema": SCHEMA, "what": "a drill with keys that were made for it and deleted; nothing was published",
        "commit": run("git", "-C", root, "rev-parse", "HEAD").strip(),
        "tree_changed": bool(run("git", "-C", root, "status", "--porcelain", "--untracked-files=no")),
        "started": datetime.now(timezone.utc).strftime(STAMP), "canary_sha256": hashlib.sha256(CANARY.encode("utf-8")).hexdigest(),
    }
    record["publisher"] = publisher_half(root, work, feed, sign_feed)
    print("the feed is signed; now the app's half ...", flush=True)
    record["client"] = client_half(root, feed)
    return record


def main(arguments=None, root=ROOT):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, required=True, help="a directory that does not exist yet; it is deleted at the end")
    parser.add_argument("--out", type=Path, default=root / "build/withdrawal-drill/record.json", help="where the record goes")
    options = parser.parse_args(arguments)
    try:
        from publisher.release import sign_feed
    except ImportError as missing:
        print(f"{missing}\ninstall publisher/release/requirements.txt first, with pip install --require-hashes --no-deps -r", file=sys.stderr)
        return 1
    work = options.work.resolve()
    options.out.parent.mkdir(parents=True, exist_ok=True)
    options.out.unlink(missing_ok=True)
    try:
        work.mkdir(parents=True)
    except FileExistsError:
        print(f"{work} is there already, and the drill deletes its directory at the end", file=sys.stderr)
        return 1
    try:
        record = drill(Path(root), work, sign_feed)
    except (Stop, ValueError, OSError) as failure:
        print(f"{failure}\nthe drill FAILED, and leaves no record", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(work)
    options.out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    for step in record["publisher"]:
        print(f"publisher: {step['step']} ({step['seconds']} s)")
    for step in record["client"]:
        print(f"client: {json.dumps(step)}")
    print("the drill passed; nothing was published")
    return 0


if __name__ == "__main__":
    sys.exit(main())
