"""Issue 14.7: known vulnerabilities in the pinned dependencies, with a stand-in for OSV. Nothing here uses the network.

The package names and advisory numbers are made up."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from datetime import date
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import osv_scan  # noqa: E402

TODAY = date(2026, 12, 23)
RELEASE = "baseReleaseRuntimeClasspath,inventoryReleaseRuntimeClasspath"
FILES = {
    "buildscript-gradle.lockfile": "# comment\norg.example:plugin:3.0=classpath\nempty=\n",
    "app/gradle.lockfile": f"org.example:both:1.0={RELEASE},baseDebugUnitTestRuntimeClasspath\norg.example:tests:2.0=baseDebugUnitTestRuntimeClasspath\nempty=lintChecks\n",
    "engine/gradle.lockfile": "org.example:tests:2.0=testRuntimeClasspath\nempty=runtimeClasspath\n",
    "update/gradle.lockfile": "empty=runtimeClasspath\n",
    "native/tuf-bridge/Cargo.lock": 'version = 4\n\n[[package]]\nname = "crate"\nversion = "0.1.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "' + "ab" * 32
                                    + '"\n\n[[package]]\nname = "tuf-bridge"\nversion = "0.1.0"\n',
    "publisher/release/requirements.txt": "# comment\npython_tuf==7.0.1 \\\n    --hash=sha256:" + "cd" * 32 + "\nother==1.6.0 \\\n    --hash=sha256:" + "ef" * 32 + "\n",
}
EXPECTED = {
    ("Maven", "org.example:plugin", "3.0"): ["buildscript-gradle.lockfile"],
    ("Maven", "org.example:both", "1.0"): ["app/gradle.lockfile, ships in the app"],
    ("Maven", "org.example:tests", "2.0"): ["app/gradle.lockfile", "engine/gradle.lockfile"],
    ("crates.io", "crate", "0.1.0"): ["native/tuf-bridge/Cargo.lock, may ship in the app"],
    ("PyPI", "python_tuf", "7.0.1"): ["publisher/release/requirements.txt"],
    ("PyPI", "other", "1.6.0"): ["publisher/release/requirements.txt"],
}


class Osv:
    """OSV's batch call: the results in the order of the queries, and a page token where a query has more of them."""

    def __init__(self, known=(), page=1000):
        self.known, self.page, self.sizes = dict(known), page, []

    def __call__(self, body):
        self.sizes.append(len(body["queries"]))
        results = []
        for query in body["queries"]:
            package = query["package"]
            found = self.known.get((package["ecosystem"], package["name"], query["version"]), [])
            start = int(query.get("page_token", "0"))
            result = {"vulns": [{"id": name, "modified": "2026-01-01T00:00:00Z"} for name in found[start:start + self.page]]} if found[start:] else {}
            if len(found) > start + self.page:
                result["next_page_token"] = str(start + self.page)
            results.append(result)
        return {"results": results}


def answer(**changes):
    return {"id": "GHSA-made-upid-0001", "package": "Maven:org.example:tests", "reason": "Only the tests load it, with input they make.", "expires": "2027-03-31", **changes}


class ScanTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name, text in FILES.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        self.answers()

    def answers(self, *entries, **changes):
        path = self.root / "third_party/advisories.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps({"schema": "ats-advisories-v1", "answers": list(entries), **changes}), encoding="utf-8")

    def scan(self, post):
        with mock.patch.object(osv_scan, "post", post), contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
            status = osv_scan.main(["--today", TODAY.isoformat()], root=self.root)
        self.printed = out.getvalue()
        return status

    def test_every_pinned_dependency_is_listed_with_the_files_that_pin_it(self):
        self.assertEqual(EXPECTED, osv_scan.packages(self.root))

    def test_a_file_that_pins_nothing_it_can_read_stops_the_scan(self):
        for name, text in (("app/gradle.lockfile", "not a lockfile"), ("publisher/release/requirements.txt", "tuf>=7.0\n"), ("publisher/release/requirements.txt", "tuf==7.0.1\n"),
                           ("native/tuf-bridge/Cargo.lock", "version = 9\n")):
            with self.subTest(text):
                self.setUp()
                (self.root / name).write_text(text, encoding="utf-8")
                self.assertEqual(1, self.scan(Osv()))
                self.assertNotIn("No known", self.printed)

    def test_no_advisory_passes_and_says_what_was_asked(self):
        osv = Osv()
        self.assertEqual(0, self.scan(osv), self.printed)
        self.assertEqual([6], osv.sizes)
        self.assertIn("6 pinned dependencies", self.printed)

    def test_an_advisory_without_an_answer_fails_and_names_where_it_is(self):
        self.assertEqual(1, self.scan(Osv({("Maven", "org.example:both", "1.0"): ["GHSA-made-upid-0001"], ("crates.io", "crate", "0.1.0"): ["RUSTSEC-0000-0001"]})))
        for expected in ("GHSA-made-upid-0001", "org.example:both 1.0", "ships in the app", "RUSTSEC-0000-0001", "https://osv.dev/vulnerability/"):
            self.assertIn(expected, self.printed)

    def test_an_answer_holds_for_one_advisory_in_one_package_until_it_expires(self):
        found = Osv({("Maven", "org.example:tests", "2.0"): ["GHSA-made-upid-0001"]})
        self.answers(answer())
        self.assertEqual(0, self.scan(found), self.printed)
        self.assertIn("Only the tests load it", self.printed)
        for day in (TODAY.isoformat(), "2027-12-23"):
            self.answers(answer(expires=day))
            self.assertEqual(0, self.scan(found), self.printed)
        for changes in ({"expires": "2026-12-22"}, {"id": "GHSA-made-upid-0002"}, {"package": "Maven:org.example:both"}, {"package": "PyPI:org.example:tests"}):
            with self.subTest(changes):
                self.answers(answer(**changes))
                self.assertEqual(1, self.scan(found))
                self.assertIn("GHSA-made-upid-0001", self.printed)

    def test_one_answer_can_hold_for_a_whole_module_that_is_not_in_the_app(self):
        # The Android Gradle plugin brings its own old libraries. One answer for each keeps the scan readable.
        plugin, both = ("Maven", "org.example:plugin", "3.0"), ("Maven", "org.example:both", "1.0")
        whole, two = answer(id="*", package="Maven:org.example:plugin"), ["GHSA-made-upid-0001", "GHSA-made-upid-0002"]
        self.answers(whole)
        self.assertEqual(0, self.scan(Osv({plugin: two})), self.printed)
        self.assertIn("GHSA-made-upid-0001, GHSA-made-upid-0002 in Maven org.example:plugin 3.0", self.printed)
        self.assertIn("2 known advisories, 0 without", self.printed)
        self.assertNotIn("no longer needed", self.printed)
        for what, entries, found in (("expired", [{**whole, "expires": "2026-12-22"}], {plugin: two}),
                                     ("a malicious package", [whole], {plugin: ["MAL-2026-1"]}),
                                     ("an answer of its own that expired", [whole, {**whole, "id": two[0], "expires": "2026-12-22"}], {plugin: two}),
                                     ("in the app", [{**whole, "package": "Maven:org.example:both"}], {both: two})):
            with self.subTest(what):
                self.answers(*entries)
                self.assertEqual(1, self.scan(Osv(found)))
                if what == "expired":
                    self.assertIn("2 known advisories, 2 without", self.printed)
        for package in ("crates.io:crate", "PyPI:other"):
            with self.subTest(package):
                self.answers({**whole, "package": package})
                self.assertEqual(1, self.scan(Osv()))
                self.assertIn("advisories.json", self.printed)

    def test_an_answer_that_nothing_needs_any_more_is_pointed_out(self):
        self.answers(answer())
        self.assertEqual(0, self.scan(Osv()))
        self.assertIn("no longer needed", self.printed)

    def test_answers_must_be_complete_and_must_end(self):
        found = Osv({("Maven", "org.example:tests", "2.0"): ["GHSA-made-upid-0001"]})
        short = answer()
        del short["reason"]
        for entries in ([short], [answer(reason=" ")], [answer(expires="soon")], [answer(expires="2027-12-24")], [answer(more="x")], [answer(), answer()], ["GHSA-made-upid-0001"], [answer(expires=20270331)]):
            with self.subTest(str(entries)[:60]):
                self.answers(*entries)
                self.assertEqual(1, self.scan(found))
                self.assertIn("advisories.json", self.printed)
        self.answers(answer(), schema="other")
        self.assertEqual(1, self.scan(found))

    def test_all_pages_and_all_batches_are_read(self):
        many = [f"GHSA-made-upid-{number:04}" for number in range(1, 8)]
        osv = Osv({("Maven", "org.example:tests", "2.0"): many, ("PyPI", "other", "1.6.0"): many[:3], ("crates.io", "crate", "0.1.0"): ["RUSTSEC-0000-0001"]}, page=2)
        with mock.patch.object(osv_scan, "BATCH", 4):
            self.assertEqual(1, self.scan(osv))
        self.assertTrue(all(size <= 4 for size in osv.sizes), osv.sizes)
        for name in (*many, "RUSTSEC-0000-0001"):
            self.assertIn(name, self.printed)
        self.assertEqual(3, self.printed.count("PyPI other 1.6.0"))

    def test_osv_that_does_not_answer_is_not_a_pass(self):
        def down(_):
            raise urllib.error.URLError("synthetic")

        def endless(body):
            return {"results": [{"next_page_token": "again"} for _ in body["queries"]]}

        for name, post in {"down": down, "one too few": lambda body: {"results": [{}] * (len(body["queries"]) - 1)}, "no results": lambda _: {}, "an error": lambda _: {"code": 3, "message": "x"},
                           "an advisory without a name": lambda body: {"results": [{"vulns": [{}]} for _ in body["queries"]]}, "endless": endless, "a list": lambda _: [],
                           "an advisory whose name is a line of its own": lambda body: {"results": [{"vulns": [{"id": "GHSA-1\nanswered until 2027"}]} for _ in body["queries"]]}}.items():
            with self.subTest(name):
                self.assertEqual(1, self.scan(post))
                self.assertIn("could not", self.printed)


class PostTest(unittest.TestCase):
    def test_the_call_is_one_bounded_https_request_that_names_no_one(self):
        class Reply(io.BytesIO):
            def __enter__(self):
                return self

        with mock.patch("urllib.request.urlopen", return_value=Reply(b'{"results": []}')) as opened:
            self.assertEqual({"results": []}, osv_scan.post({"queries": []}))
        request, = opened.call_args.args
        self.assertEqual("https://api.osv.dev/v1/querybatch", request.full_url)
        self.assertEqual({"Content-type": "application/json", "User-agent": "android-threat-scanner"}, request.headers)
        self.assertGreater(opened.call_args.kwargs["timeout"], 0)
        with mock.patch.object(osv_scan, "MAX_REPLY", 15), mock.patch("urllib.request.urlopen", return_value=Reply(b'{"results": []}   ')), self.assertRaises(ValueError):
            osv_scan.post({"queries": []})


class RepositoryTest(unittest.TestCase):
    def test_the_committed_answers_are_well_formed(self):
        """Whether one has expired is for the weekly scan: a test must not begin to fail by itself."""
        answers = osv_scan.read_answers(ROOT, date.today())
        self.assertTrue(all(isinstance(key, tuple) for key in answers))


if __name__ == "__main__":
    unittest.main()
