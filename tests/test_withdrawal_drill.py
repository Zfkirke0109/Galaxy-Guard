"""Issue 14.6: the withdrawal drill. The publisher's half runs for real, with keys made for each test. Gradle is a stand-in
that reads every state of the feed with python-tuf's own client; the app's client is tested by SignedUpdateRoundTripTest.

Needs python-tuf, as tests/test_sign_feed.py does; without it these tests skip, unless TUF_REFERENCE_REQUIRED=1 (as in CI).
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import publisher.release  # noqa: E402
from tools import withdrawal_drill  # noqa: E402

try:
    from publisher.release import sign_feed  # noqa: F401
    MISSING = None
except ImportError as error:
    MISSING = str(error)

SHIPPED = (ROOT / "seed/echap.sha256").read_bytes()
CANARY = hashlib.sha256(withdrawal_drill.CANARY.encode("utf-8")).hexdigest()

# In place of gradlew: a TUF client that keeps its trusted metadata, and notes what each state of the feed says.
CLIENT = textwrap.dedent('''\
    import json, os, pathlib, sys
    sys.path.insert(0, REPOSITORY)
    from publisher.release import sign_feed
    feed = pathlib.Path(next(a for a in sys.argv if a.startswith("-PwithdrawalDrill=")).split("=", 1)[1])
    pathlib.Path(LOG).write_text(json.dumps([sys.argv[1:], os.getcwd(), sorted(p.name for p in feed.parent.iterdir())]))
    canary = (feed / "canary.txt").read_bytes()
    client = sign_feed.ReferenceClient(feed, (feed / "trusted_root.json").read_bytes(), feed.parent / "reference")
    seen = []
    for step in json.loads((feed / "index.json").read_text("utf-8"))["steps"]:
        catalog, records = client.fetch(["catalog.json", "echap.sha256"], feed / step["repository"])
        catalog = json.loads(catalog)
        assert catalog["generation"] == step["generation"]
        seen.append([step["name"], catalog["generation"], sign_feed.sha256(canary) in records.decode().split(), sign_feed.sha256(records), catalog["withdrawals"]])
    if MODE == "fails":
        print("SignedUpdateRoundTripTest > aWithdrawnRecordNoLongerMatchesAndDoesNotComeBack FAILED")
        sys.exit(1)
    if MODE != "silent":
        (feed / "client.json").write_text(json.dumps(seen))
''')


@unittest.skipIf(MISSING and os.environ.get("TUF_REFERENCE_REQUIRED") != "1", f"python-tuf missing: {MISSING}")
class WithdrawalDrillTest(unittest.TestCase):
    def setUp(self):
        if MISSING:
            self.fail(f"TUF_REFERENCE_REQUIRED=1 but python-tuf is missing: {MISSING}")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root, self.work, self.out = self.tmp / "repository", self.tmp / "work", self.tmp / "out/record.json"
        self.root.mkdir()
        shutil.copytree(ROOT / "publisher", self.root / "publisher", ignore=shutil.ignore_patterns("__pycache__", "*-fixtures", "tuf-vectors"))
        (self.root / "seed").symlink_to(ROOT / "seed")
        self.git("init", "-q")
        for setting in (("commit.gpgsign", "false"), ("core.hooksPath", os.devnull)):  # not the key and the hooks of whoever runs the tests
            self.git("config", *setting)
        self.git("add", "publisher", "seed")
        self.git("commit", "-qm", "synthetic")
        self.client("passes")

    def git(self, *arguments):
        return subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *arguments], check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout.strip()

    def client(self, mode):
        gradlew = self.root / "gradlew"
        gradlew.write_text(f"#!{sys.executable}\nREPOSITORY, LOG, MODE = {str(self.root)!r}, {str(self.tmp / 'log.json')!r}, {mode!r}\n{CLIENT}", encoding="utf-8")
        gradlew.chmod(0o755)

    def run_drill(self, *arguments):
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            code = withdrawal_drill.main(["--work", str(self.work), "--out", str(self.out), *arguments], root=self.root)
        return code, said.getvalue()

    def stops(self, words):
        """The drill fails, says why, and leaves neither a record nor its keys."""
        self.out.parent.mkdir(exist_ok=True)
        self.out.write_text("an earlier record")
        code, said = self.run_drill()
        self.assertEqual(1, code, said)
        self.assertIn(words, said)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.work.exists())

    def test_a_mistake_is_published_corrected_and_offered_again(self):
        code, said = self.run_drill()
        self.assertEqual(0, code, said)
        record = json.loads(self.out.read_text("utf-8"))
        mistake, correction, again = record["client"]
        # What an independent client read: the shipped list and one more, then the shipped list byte for byte.
        self.assertEqual(["mistake", 2, True], mistake[:3])
        self.assertEqual([], mistake[4])
        self.assertEqual(["correction", 3, False, hashlib.sha256(SHIPPED).hexdigest()], correction[:4])
        self.assertEqual([("echap", CANARY)], [(w["source"], w["sha256"]) for w in correction[4]])
        self.assertTrue(correction[4][0]["reason"] and correction[4][0]["reviewer"])
        self.assertEqual(["again", *mistake[1:]], again)

        self.assertEqual("ats-withdrawal-drill-v1", record["schema"])
        self.assertIn("nothing was published", record["what"])
        self.assertEqual((self.git("rev-parse", "HEAD"), False), (record["commit"], record["tree_changed"]))
        self.assertEqual(CANARY, record["canary_sha256"])
        self.assertRegex(record["started"], r"^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        steps = [step["step"] for step in record["publisher"]]
        self.assertEqual(["mistake: candidate", "mistake: generation 2", "mistake: signed", "correction: candidate", "correction: generation 3", "correction: signed",
                          "again: refused by the publish command", "again: signed all the same"], steps[2:])
        self.assertTrue(all(0 <= step["seconds"] < 60 for step in record["publisher"]))
        # What each candidate changed. No automatic gate asks for a review of one wrong record in 3,229.
        self.assertEqual({"added": 1, "removed": 0, "withdrawn": 0, "review_required": False}, record["publisher"][2]["changes"])
        self.assertEqual({"added": 0, "removed": 1, "withdrawn": 1, "review_required": False}, record["publisher"][5]["changes"])

        arguments, directory, beside = json.loads((self.tmp / "log.json").read_text("utf-8"))
        self.assertEqual(str(self.root), directory)
        self.assertEqual(":app:testBaseDebugUnitTest", arguments[arguments.index("--tests") - 1])
        self.assertEqual("com.zfkirke0109.threatscanner.updates.SignedUpdateRoundTripTest.aWithdrawnRecordNoLongerMatchesAndDoesNotComeBack", arguments[arguments.index("--tests") + 1])
        self.assertNotIn("keys", beside, "the keys are gone before anything but the publisher runs")
        self.assertFalse(self.work.exists())
        self.assertIn("mistake", said)

    def test_a_folder_inside_another_repository_is_refused(self):
        """Git would answer with the other project's commit, and the record would name it."""
        shutil.rmtree(self.root / ".git")
        subprocess.run(["git", "init", "-q", str(self.tmp)], check=True)
        subprocess.run(["git", "-C", str(self.tmp), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                        "-c", "core.hooksPath=" + os.devnull, "commit", "-q", "--allow-empty", "-m", "another project"], check=True)
        self.stops("no checkout of its own")
        self.assertFalse((self.tmp / "log.json").exists())

    def test_changes_that_are_not_committed_are_recorded(self):
        with (self.root / "publisher/withdrawals.json").open("a") as file:
            file.write("\n")
        self.assertEqual(0, self.run_drill()[0])
        self.assertTrue(json.loads(self.out.read_text("utf-8"))["tree_changed"])

    def test_a_client_that_fails_or_does_not_run_leaves_no_record(self):
        self.client("fails")
        self.stops("aWithdrawnRecordNoLongerMatchesAndDoesNotComeBack FAILED")
        self.client("silent")
        self.stops("the app's half did not run")

    def test_a_publisher_that_does_not_correct_or_protect_is_noticed(self):
        for file, old, new, words in (
            ("build_feed.py", "withdrawals = load_withdrawals(args.withdrawals)", "withdrawals = []", "the correction is not the shipped list"),
            ("build_feed.py", "logical = (", "hashes = hashes[1:]\n    logical = (", "the mistake is not the shipped list and one more"),
            ("release/sign_feed.py", "if current is not None and not allow_regression:", "if False:", "accepted a generation older than the published one"),
            # A command that fails for a reason of its own has refused nothing.
            ("release/sign_feed.py", 'raise ValueError(f"Generation {generation} cannot replace', 'raise ValueError(f"No space left for {generation} on', "No space left for 2"),
        ):
            with self.subTest(words):
                path = self.root / "publisher" / file
                source = path.read_text("utf-8")
                self.assertEqual(1, source.count(old))
                path.write_text(source.replace(old, new), "utf-8")
                self.stops(words)
                path.write_text(source, "utf-8")

    def test_a_directory_that_is_there_already_is_left_alone(self):
        self.work.mkdir()
        (self.work / "mine").write_text("keep")
        code, said = self.run_drill()
        self.assertEqual((1, "keep"), (code, (self.work / "mine").read_text()))
        self.assertIn("is there already", said)


class WithoutPythonTufTest(unittest.TestCase):
    def test_the_test_it_runs_exists(self):
        name, test = withdrawal_drill.TEST.rsplit(".", 1)
        source = (ROOT / "app/src/test/java" / (name.replace(".", "/") + ".kt")).read_text("utf-8")
        self.assertIn(f"fun {test}()", source)
        for used in ("canary.txt", "client.json", "trusted_root.json", "index.json", '"mistake", "correction", "again"'):
            self.assertIn(used, source)
        self.assertIn('providers.gradleProperty("withdrawalDrill").orNull?.let { systemProperty("withdrawal.drill", it) }', (ROOT / "app/build.gradle.kts").read_text("utf-8"))

    def test_it_says_what_to_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            said = io.StringIO()
            with mock.patch.dict(sys.modules, {"publisher.release.sign_feed": None}), mock.patch.dict(vars(publisher.release)), contextlib.redirect_stderr(said):
                vars(publisher.release).pop("sign_feed", None)  # An earlier import leaves it there.
                self.assertEqual(1, withdrawal_drill.main(["--work", tmp + "/work", "--out", tmp + "/record.json"], root=Path(tmp)))
            self.assertIn("publisher/release/requirements.txt", said.getvalue())
            self.assertEqual([], os.listdir(tmp))


if __name__ == "__main__":
    unittest.main()
