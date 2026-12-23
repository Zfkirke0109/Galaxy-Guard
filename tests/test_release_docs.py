"""Issue 14.8: the release documents exist, agree with the app and its tools, and mark what only the maintainer can supply."""
import contextlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import check_release_docs, release_rehearsal  # noqa: E402


def read(path):
    return (ROOT / path).read_text("utf-8")


def plain(text):
    return re.sub(r"\s+", " ", text)


class CheckTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.write("app/build.gradle.kts", 'android {\n        versionName = "1.2.0"\n}\n')
        self.write("tools/act.py", '# There is no --sign here.\nparser.add_argument("--out")\nparser.add_argument("--channel")\n')
        for path in check_release_docs.DOCUMENTS:
            self.write(path, "# Title\n\nText.\n")
        self.write("CHANGELOG.md", "# Changelog\n\n## 1.2.0 (not released)\n\n- First.\n\n## 1.1.0\n")

    def write(self, path, text):
        (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path).write_text(text, "utf-8")

    def problems(self):
        return check_release_docs.problems(self.root)

    def test_whole_documents_have_no_problem_and_nothing_open(self):
        self.write("docs/Release_Checklist.md", "# T\n\n[a](Privacy_Policy.md#in-short) [b](../SECURITY.md) [c](https://example.org/x) [d](#t) `docs/Privacy_Policy.md`\n\n```sh\npython3 tools/act.py --out DIR\n```\n")
        self.assertEqual([], self.problems())
        self.assertEqual([], check_release_docs.open_placeholders(self.root))

    def test_what_is_open_is_listed_with_its_place(self):
        self.write("SECURITY.md", "# T\n\nWrite to [MAINTAINER: an address], or to [MAINTAINER: another one].\n")
        self.write("docs/Privacy_Policy.md", "# T\n[MAINTAINER: one that nobody closed\n")
        self.assertEqual([("SECURITY.md", 3, "an address"), ("SECURITY.md", 3, "another one"), ("docs/Privacy_Policy.md", 2, "one that nobody closed")],
                         check_release_docs.open_placeholders(self.root))

    def test_what_is_wrong_is_named(self):
        for expected, path, text in (
            ("docs/Privacy_Policy.md is missing", "docs/Privacy_Policy.md", None),
            ("SECURITY.md links to docs/Gone.md, which is not there", "SECURITY.md", "[x](docs/Gone.md)"),
            ("docs/Incident_Runbook.md names tools/gone.py, which is not there", "docs/Incident_Runbook.md", "Run `tools/gone.py`."),
            # A command in a list is indented like the list, or the block would end before it.
            ("docs/Incident_Runbook.md names tools/gone.py, which is not there", "docs/Incident_Runbook.md", "1. Run it:\n\n   ```sh\n   python3 tools/gone.py\n   ```"),
            ("docs/Release_Checklist.md gives tools/act.py the option --sign, which it does not have", "docs/Release_Checklist.md", "```sh\npython3 tools/act.py --channel base --sign KEY\n```"),
            ("docs/Release_Checklist.md gives tools/act.py the option --key, which it does not have", "docs/Release_Checklist.md", "```sh\nbuild/python-tuf/bin/python tools/act.py --key KEY\n```"),
            ("CHANGELOG.md does not start with 1.2.0, the version in app/build.gradle.kts", "CHANGELOG.md", "# Changelog\n\n## 1.1.0\n\n## 1.2.0\n"),
            ("CHANGELOG.md does not start with 1.2.0, the version in app/build.gradle.kts", "CHANGELOG.md", "# Changelog\n"),
        ):
            with self.subTest(expected):
                before = (self.root / path).read_text("utf-8")
                if text is None:
                    (self.root / path).unlink()
                else:
                    self.write(path, text)
                self.assertEqual([expected], self.problems())
                self.write(path, before)

    def test_the_command_fails_until_nothing_is_open(self):
        def run():
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                return check_release_docs.main(["--root", str(self.root)]), out.getvalue(), err.getvalue()
        self.assertEqual((0, "the release documents are complete\n", ""), run())
        self.write("SECURITY.md", "Write to [MAINTAINER: an address].\n")
        self.assertEqual((1, "", "SECURITY.md:1: the maintainer has to supply: an address\n1 open, 0 wrong\n"), run())
        self.write("SECURITY.md", "[x](Gone.md)\n")
        self.assertEqual((1, "", "SECURITY.md links to Gone.md, which is not there\n0 open, 1 wrong\n"), run())


class DocumentsTest(unittest.TestCase):
    def test_the_documents_are_whole(self):
        self.assertEqual([], check_release_docs.problems(ROOT))

    def test_what_only_the_maintainer_knows_is_open_and_not_invented(self):
        text = {path: [found for where, _, found in check_release_docs.open_placeholders(ROOT) if where == path] for path in check_release_docs.DOCUMENTS}
        for path, wanted in {"SECURITY.md": ("contact",), "docs/Privacy_Policy.md": ("a draft and not in force", "publishes the app", "contact", "date", "logs", "public address"),
                             "docs/Incident_Runbook.md": ("incident owner", "second maintainer"), "docs/Release_Checklist.md": ("certificate",)}.items():
            for words in wanted:
                with self.subTest(f"{path}: {words}"):
                    self.assertTrue(any(words in found for found in text[path]), text[path])
            # An address in the text itself would be one that nobody confirmed.
            self.assertEqual([], re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", read(path)), path)

    def test_commands_that_need_python_tuf_use_the_python_that_has_it(self):
        self.assertIn("\npython3 -m venv build/python-tuf\nbuild/python-tuf/bin/pip install --require-hashes --no-deps -r publisher/release/requirements.txt\n", read("docs/Android_and_Release.md"))
        for path in ("docs/Incident_Runbook.md", "docs/Release_Checklist.md"):
            with self.subTest(path):
                self.assertEqual([], re.findall(r"(?m)^ *python3 (?:publisher/release/sign_feed|tools/withdrawal_drill)\.py.*$", read(path)))

    def test_the_privacy_policy_says_what_the_app_reads_keeps_and_sends(self):
        policy = plain(read("docs/Privacy_Policy.md"))
        agent = re.search(r'"(ThreatScannerUpdate/\d+)"', read("app/src/main/java/com/zfkirke0109/threatscanner/updates/HttpsFetcher.kt"))[1]
        # What the app's notice names before the first check of installed apps, in either channel's wording.
        named = set(re.findall(r"For each app it reads (.+?), and its APK files\.", read("app/src/main/res/values/strings.xml")))
        self.assertEqual(1, len(named), named)
        for fact in (
            "Android Threat Scanner", agent, "IP address", *named, "the time of its last update",
            "names, types, sizes and content of the files in it, and when each was last changed",
            "a private copy", "SHA-256", "Share", "backup", "Clear storage",
        ):
            with self.subTest(fact):
                self.assertIn(fact, policy)

    def test_the_privacy_policy_can_be_shown_as_it_stands(self):
        """The app shows it as plain text, a heading for every paragraph that starts with "#" and nothing else of Markdown."""
        policy = read("docs/Privacy_Policy.md")
        self.assertEqual([], re.findall(r"\*|_|`|\]\(|[<>|]|&\w+;|\n{3}", policy.replace("QUERY_ALL_PACKAGES", "")))
        first, *others = policy.strip().split("\n\n")
        self.assertRegex(first, r"\A# .+\Z")
        for paragraph in others:
            if re.search("(?m)^#", paragraph):
                self.assertRegex(paragraph, r"\A## .+\Z")

    def test_the_checklist_signs_as_the_rehearsal_does(self):
        checklist = read("docs/Release_Checklist.md")
        self.assertIn(" ".join(release_rehearsal.SIGNING), checklist)
        self.assertIn("apksigner verify --verbose --print-certs", checklist)


if __name__ == "__main__":
    unittest.main()
