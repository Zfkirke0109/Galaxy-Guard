import csv
import hashlib
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
import xml.etree.ElementTree as ET
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from publisher import build_feed
from tools import evaluate, scan

REV = "a" * 40
DATE = "2026-10-20T19:19:33Z"
A = "ab" * 32
B = "cd" * 32


def csv_bytes(*values):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(build_feed.COLUMNS)
    for digest in values:
        writer.writerow([digest, "org.example.fixture", "0" * 40, "1", "Harmless fixture"])
    return buf.getvalue().encode()


class SeedTests(unittest.TestCase):
    def test_shipped_seed_is_consistent(self):
        seed = ROOT / "seed"
        meta = json.loads((seed / "provenance.json").read_text())
        normalized = (seed / "echap.sha256").read_bytes()
        digests = normalized.decode("ascii").splitlines()
        self.assertEqual(digests, sorted(set(digests)))
        self.assertTrue(all(build_feed.DIGEST.fullmatch(h) for h in digests))
        self.assertGreater(len(digests), 0)
        self.assertEqual(len(digests), meta["unique_hashes"])
        self.assertEqual(hashlib.sha256(normalized).hexdigest(), meta["canonical_sha256"])
        self.assertEqual(hashlib.sha256((seed / "indicators.sqlite").read_bytes()).hexdigest(), meta["sqlite_sha256"])
        with closing(sqlite3.connect((seed / "indicators.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual([r[0] for r in db.execute("SELECT sha256 FROM artifact_hash ORDER BY sha256")], digests)
            self.assertEqual(db.execute("SELECT revision, license FROM source WHERE id='echap'").fetchone(),
                             (meta["revision"], "CC-BY-4.0"))
            plan = db.execute("EXPLAIN QUERY PLAN SELECT 1 FROM artifact_hash WHERE sha256=?", (digests[0],)).fetchall()
            self.assertIn("SEARCH", str(plan))

    def test_listed_digest(self):
        digest = (ROOT / "seed/echap.sha256").read_text().splitlines()[0]
        self.assertEqual(scan.look_up(digest)["outcome"], "SOURCE_LISTED")

    def test_marker_and_ordinary(self):
        for name, outcome in [("self-test.txt", "TEST_MARKER"), ("ordinary.txt", "NO_KNOWN_MATCH")]:
            with (ROOT / "fixtures" / name).open("rb") as stream:
                digest = scan.stream_hash(stream)
            self.assertEqual(scan.look_up(digest)["outcome"], outcome)

    def test_inclusive_size_and_eof(self):
        self.assertEqual(scan.stream_hash(io.BytesIO(b"abc"), 3), hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(scan.stream_hash(io.BytesIO(b""), 0), hashlib.sha256(b"").hexdigest())
        with self.assertRaises(ValueError):
            scan.stream_hash(io.BytesIO(b"abcd"), 3)

    def test_corrupt_cache_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp)
            (dst / "provenance.json").write_bytes((ROOT / "seed/provenance.json").read_bytes())
            (dst / "indicators.sqlite").write_bytes(b"damaged fixture")
            with self.assertRaises(ValueError):
                scan.look_up(A, dst)

    def test_input_error_has_no_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run([sys.executable, str(ROOT / "tools/scan.py"), str(Path(tmp) / "missing")],
                                 capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)
        self.assertEqual(json.loads(res.stdout)["coverage"], "incomplete")
        self.assertNotIn("outcome", json.loads(res.stdout))

    def test_reject_invalid_lookup(self):
        with self.assertRaises(ValueError):
            scan.look_up("0" * 40)

    def test_self_test_has_project_provenance(self):
        item = scan.look_up(scan.MARKER)
        self.assertEqual(item["evidence_source"], "project-self-test")
        self.assertEqual(item["database_source"], "echap")


class FakeStream(io.RawIOBase):
    """A provider stream whose read() result is scripted by the test."""
    def __init__(self, read):
        self._read = read

    def readable(self):
        return True

    def read(self, size=-1):
        return self._read(size)


class ReportParityTests(unittest.TestCase):
    """tools/scan.py reports the engine's ScanReport v1 (docs/Execution_Plan.md section 5) under `report`."""
    ENGINE = ROOT / "engine/src/main/java/com/zfkirke0109/threatscanner/engine/report"

    def engine_constants(self, name):
        import re
        text = (self.ENGINE / f"{name}.java").read_text(encoding="utf-8")
        body = text[text.index("{", text.index("enum ")) + 1:]
        body = re.sub(r"/\*.*?\*/|//[^\n]*", "", body, flags=re.S)
        body = re.split(r"[;}]", body, maxsplit=1)[0]
        return {c.strip() for c in body.split(",") if c.strip()}

    def seed_database(self):
        meta = json.loads((ROOT / "seed/provenance.json").read_text(encoding="utf-8"))
        return {"source": "echap", "revision": meta["revision"], "source_date": meta["source_commit_utc"],
                "count": meta["unique_hashes"], "generation": 1}

    def test_report_values_match_engine_enums(self):
        self.assertLessEqual(set(scan.VERDICTS), self.engine_constants("Verdict"))
        self.assertLessEqual(set(scan.COVERAGES), self.engine_constants("Coverage"))
        self.assertLessEqual(set(scan.REASONS), self.engine_constants("Reason"))
        self.assertIn("NO_KNOWN_MATCH", self.engine_constants("Verdict"))

    def test_report_parity_fields(self):
        fixture = ROOT / "fixtures/self-test.txt"
        marker = scan.scan_file(fixture)
        # Legacy fields keep their meaning; README and Verification examples stay valid.
        self.assertEqual((marker["outcome"], marker["coverage"]), ("TEST_MARKER", "whole_file_hash"))
        self.assertEqual(marker["report"], {
            "schema": 1, "verdict": "SELF_TEST", "coverage": "COMPLETE", "reason": None,
            "sha256": scan.MARKER, "bytes_read": fixture.stat().st_size, "database": self.seed_database(),
            "evidence": [{"source": "project-self-test", "evidence_id": "self-test-v1",
                          "strength": "exact-hash", "category": "test-marker"}]})
        ordinary = scan.scan_file(ROOT / "fixtures/ordinary.txt")["report"]
        self.assertEqual((ordinary["verdict"], ordinary["coverage"], ordinary["reason"], ordinary["evidence"]),
                         ("NO_KNOWN_MATCH", "COMPLETE", None, []))
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "listed.bin"
            sample.write_bytes(b"harmless listed fixture")
            digest = hashlib.sha256(sample.read_bytes()).hexdigest()
            build_feed.build(csv_bytes(digest), REV, DATE, Path(tmp) / "seed")
            listed = scan.scan_file(sample, Path(tmp) / "seed")
        self.assertEqual(listed["outcome"], "SOURCE_LISTED")
        self.assertEqual(listed["report"], {
            "schema": 1, "verdict": "REVIEW", "coverage": "COMPLETE", "reason": None, "sha256": digest,
            "bytes_read": 23, "database": {"source": "echap", "revision": REV, "source_date": DATE,
                                           "count": 1, "generation": 1},
            "evidence": [{"source": "echap", "evidence_id": digest, "strength": "exact-hash",
                          "category": "surveillance-associated"}]})

    def test_stopped_reads_have_their_own_reason(self):
        ordinary = ROOT / "fixtures/ordinary.txt"
        with tempfile.TemporaryDirectory() as tmp:
            damaged = Path(tmp) / "damaged"
            damaged.mkdir()
            (damaged / "provenance.json").write_bytes((ROOT / "seed/provenance.json").read_bytes())
            (damaged / "indicators.sqlite").write_bytes(b"damaged fixture")
            def failing(size):
                raise OSError(5, "Input/output error")
            cases = [
                ("OVERSIZE", 5, lambda: scan.scan_file(ordinary, limit=4)),
                ("UNAVAILABLE", 0, lambda: scan.scan_file(Path(tmp) / "missing")),
                ("DATABASE_UNAVAILABLE", ordinary.stat().st_size, lambda: scan.scan_file(ordinary, damaged)),
            ]
            for reason, size, run in cases:
                with self.subTest(reason=reason):
                    self.assert_stopped(run(), reason, size)
        scripted = [
            ("ACCESS_DENIED", dict(side_effect=PermissionError(13, "Permission denied"))),
            ("READ_ERROR", dict(return_value=FakeStream(failing))),
            ("STALLED", dict(return_value=FakeStream(lambda size: None))),
        ]
        for reason, behaviour in scripted:
            with self.subTest(reason=reason), patch.object(Path, "open", **behaviour):
                self.assert_stopped(scan.scan_file(ordinary), reason, 0)

    def assert_stopped(self, result, reason, bytes_read):
        self.assertEqual(result["coverage"], "incomplete")
        self.assertNotIn("outcome", result)
        self.assertEqual(result["report"], {
            "schema": 1, "verdict": "NONE", "coverage": "INCOMPLETE", "reason": reason, "sha256": None,
            "bytes_read": bytes_read, "database": None, "evidence": []})

    def test_cli_prints_the_report(self):
        tool = [sys.executable, str(ROOT / "tools/scan.py")]
        ok = subprocess.run(tool + [str(ROOT / "fixtures/ordinary.txt")], capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0)
        self.assertEqual(json.loads(ok.stdout)["report"]["verdict"], "NO_KNOWN_MATCH")
        with tempfile.TemporaryDirectory() as tmp:
            missing = subprocess.run(tool + [str(Path(tmp) / "missing")], capture_output=True, text=True)
        self.assertEqual(missing.returncode, 2)
        self.assertEqual(json.loads(missing.stdout)["report"]["reason"], "UNAVAILABLE")
        # A digest lookup reads no file, so it has no scan report.
        lookup = subprocess.run(tool + ["--lookup", scan.MARKER], capture_output=True, text=True)
        self.assertEqual(lookup.returncode, 0)
        self.assertIsNone(json.loads(lookup.stdout)["report"])


class PublisherTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(build_feed.normalize(csv_bytes(B, A.upper(), B)), ([A, B], 3))

    def test_empty_schema_changed_malformed(self):
        for data in (csv_bytes(), b"digest\n", csv_bytes("x" * 64), csv_bytes(A) + b"1,2\n"):
            with self.subTest(data=data[:20]), self.assertRaises(ValueError):
                build_feed.normalize(data)

    def test_bounded_input(self):
        with self.assertRaises(ValueError):
            build_feed.normalize(b"a" * (build_feed.MAX_BYTES + 1))

    def test_rebuild_and_atomic_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            first = build_feed.build(csv_bytes(B, A, B), REV, DATE, a)
            second = build_feed.build(csv_bytes(A, B), REV, DATE, b)
            self.assertEqual(first["canonical_sha256"], second["canonical_sha256"])
            self.assertNotEqual(first["raw_sha256"], second["raw_sha256"])
            self.assertEqual(scan.look_up(B, a)["outcome"], "SOURCE_LISTED")
            self.assertEqual(build_feed.compare(a, b), {"baseline": 2, "added": 0, "removed": 0})
            with self.assertRaises(ValueError):
                build_feed.build(csv_bytes(A), REV, DATE, a)
            self.assertEqual(scan.look_up(B, a)["outcome"], "SOURCE_LISTED")

    def test_invalid_revision_or_date_never_creates_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "candidate"
            for rev, stamp in (("master", DATE), (REV, "invalid")):
                with self.assertRaises(ValueError):
                    build_feed.build(csv_bytes(A), rev, stamp, p)
            self.assertFalse(p.exists())

    def test_scheduled_entry_uses_a_pinned_csv(self):
        metadata = json.dumps([{"sha": REV, "commit": {"committer": {"date": DATE}}}]).encode()
        calls = []
        def fake(url, cap):
            calls.append(url)
            return metadata if len(calls) == 1 else csv_bytes(A)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "new"
            with patch.object(sys, "argv", ["builder", "--latest", "--out", str(dest)]), \
                    patch.object(build_feed, "download", side_effect=fake), redirect_stdout(io.StringIO()) as out:
                build_feed.main()
            self.assertEqual(calls, [build_feed.API + "master", build_feed.RAW + "/" + REV + "/samples.csv"])
            self.assertEqual(json.loads(out.getvalue())["state"], "review_candidate")
            self.assertEqual(scan.look_up(A, dest)["outcome"], "SOURCE_LISTED")

    def test_upstream_failure_leaves_no_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "new"
            with patch.object(sys, "argv", ["builder", "--latest", "--out", str(dest)]), \
                    patch.object(build_feed, "download", return_value=b"[]"), self.assertRaises(ValueError):
                build_feed.main()
            self.assertFalse(dest.exists())


class AccuracyTests(unittest.TestCase):
    def test_counts_and_denominators(self):
        with (ROOT / "fixtures/metrics-example.csv").open() as stream:
            r = evaluate.evaluate(csv.DictReader(stream))
        self.assertEqual(r["precision_high"]["n"], 1)
        self.assertEqual(r["recall_end_to_end_high"]["value"], .5)
        self.assertEqual(r["fpr_completed_high"]["n"], 2)
        self.assertEqual(r["coverage"]["value"], .8)
        self.assertEqual(r["review_rate_completed_benign"]["value"], .5)

    def test_abstained_and_incomplete_positives_remain_in_recall(self):
        rows = [{"unit_id": str(i), "truth": "malicious", "decision": d}
                for i, d in enumerate(["high", "review", "incomplete", "none"])]
        self.assertEqual(evaluate.evaluate(rows)["recall_end_to_end_high"]["value"], .25)

    def test_undefined_and_uncertainty(self):
        self.assertIsNone(evaluate.evaluate([])["precision_high"]["value"])
        self.assertIsNone(evaluate.rate(0, 0)["wilson95"])
        self.assertLess(evaluate.rate(0, 4000)["wilson95"][1], .001)
        self.assertGreater(evaluate.rate(0, 50)["wilson95"][1], .05)

    def test_bad_labels_and_duplicate_units(self):
        row = {"unit_id": "unit", "truth": "benign", "decision": "none"}
        for rows in ([row, row], [{**row, "truth": "unknown"}], [{**row, "decision": "clean"}]):
            with self.assertRaises(ValueError):
                evaluate.evaluate(rows)

    def test_partial_positive_preserves_finding_and_coverage(self):
        rows = [
            {"unit_id": "a", "truth": "benign", "decision": "high", "coverage": "partial"},
            {"unit_id": "b", "truth": "benign", "decision": "none", "coverage": "complete"},
            {"unit_id": "c", "truth": "malicious", "decision": "high", "coverage": "partial"},
        ]
        r = evaluate.evaluate(rows)
        self.assertEqual(r["coverage"]["value"], 1 / 3)
        self.assertEqual(r["precision_high"]["value"], .5)
        self.assertEqual(r["fpr_completed_high"]["value"], 0)
        self.assertEqual(r["false_alerts_per_eligible_benign"]["value"], .5)
        self.assertEqual(r["recall_end_to_end_high"]["value"], 1)

    def test_inconsistent_coverage_is_rejected(self):
        row = {"unit_id": "a", "truth": "benign", "decision": "none", "coverage": "partial"}
        with self.assertRaises(ValueError):
            evaluate.evaluate([row])


class ProjectTests(unittest.TestCase):
    def test_wrapper_matches_published_checksums(self):
        wrapper = ROOT / "gradle/wrapper/gradle-wrapper.jar"
        self.assertEqual(hashlib.sha256(wrapper.read_bytes()).hexdigest(),
                         "497c8c2a7e5031f6aa847f88104aa80a93532ec32ee17bdb8d1d2f67a194a9c7")
        self.assertIn("distributionSha256Sum=553c78f50dafcd54d65b9a444649057857469edf836431389695608536d6b746",
                      (wrapper.parent / "gradle-wrapper.properties").read_text())
        with zipfile.ZipFile(wrapper) as jar:
            self.assertIsNone(jar.testzip())

    def test_ci_installs_the_compile_sdk_platform(self):
        # Google publishes API 37 as platforms;android-37.0; "platforms;android-37" is not a package.
        import re
        build = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        level = re.search(r"compileSdk = (\d+)", build).group(1)
        workflow = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        self.assertIn(f'"platforms;android-{level}.0"', workflow)
        for doc in ("README.md", "docs/Android_and_Release.md"):
            text = (ROOT / doc).read_text(encoding="utf-8")
            self.assertNotIn(f'"platforms;android-{level}"', text, doc)

    def test_engine_suites_registered(self):
        # Gradle's JUnit task is disabled for :engine; every suite must run through EngineSelfTest.
        test_dir = ROOT / "engine/src/test/java/com/zfkirke0109/threatscanner/engine"
        runner = (test_dir / "EngineSelfTest.java").read_text(encoding="utf-8")
        suites = sorted(p.stem for p in test_dir.rglob("*Test.java") if p.stem != "EngineSelfTest")
        self.assertTrue(suites)
        for name in suites:
            self.assertIn(name + ".class", runner, f"{name} is not registered in EngineSelfTest.SUITES")
        build = (ROOT / "engine/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("enabled = false", build)
        self.assertIn("dependsOn(engineSelfTest)", build)

    def test_android_starter_manifest_scope(self):
        manifest = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
        self.assertFalse(manifest.findall("uses-permission"))
        for path in (ROOT / "app/src/main/res").rglob("*.xml"):
            ET.parse(path)
        ns = "{http://schemas.android.com/apk/res/android}"
        self.assertEqual(manifest.find("application").get(ns + "allowBackup"), "false")
        self.assertEqual(manifest.find("application/activity").get(ns + "exported"), "true")

    def test_fixture_provider_is_debug_only_and_private(self):
        # Instrumented scan tests read scripted documents through a real ContentResolver.
        ns = "{http://schemas.android.com/apk/res/android}"
        main = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
        self.assertFalse(main.findall("application/provider"))
        debug = ET.parse(ROOT / "app/src/debug/AndroidManifest.xml").getroot()
        providers = debug.findall("application/provider")
        self.assertEqual([p.get(ns + "name") for p in providers], [".FixtureProvider"])
        self.assertEqual(providers[0].get(ns + "exported"), "false")
        self.assertIsNone(providers[0].get(ns + "grantUriPermissions"))
        self.assertTrue((ROOT / "app/src/debug/java/com/zfkirke0109/threatscanner/FixtureProvider.kt").exists())
        self.assertFalse((ROOT / "app/src/main/java/com/zfkirke0109/threatscanner/FixtureProvider.kt").exists())

    def test_backup_and_device_transfer_exclude_app_data(self):
        # allowBackup="false" stops cloud backup but, from Android 12, not device-to-device transfer.
        # Scan results and evidence describe one device, so no app data domain may leave it either way.
        ns = "{http://schemas.android.com/apk/res/android}"
        app = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot().find("application")
        self.assertEqual(app.get(ns + "dataExtractionRules"), "@xml/data_extraction_rules")
        rules = ET.parse(ROOT / "app/src/main/res/xml/data_extraction_rules.xml").getroot()
        self.assertEqual(rules.tag, "data-extraction-rules")
        domains = {"root", "file", "database", "sharedpref", "external",
                   "device_root", "device_file", "device_database", "device_sharedpref"}
        for section in ("cloud-backup", "device-transfer"):
            node = rules.find(section)
            self.assertIsNotNone(node, section)
            self.assertFalse(node.findall("include"), section)
            excluded = {e.get("domain") for e in node.findall("exclude") if e.get("path") == "."}
            self.assertEqual(excluded, domains, section)
        # API 28-30 read fullBackupContent instead; it must exclude the same domains.
        self.assertEqual(app.get(ns + "fullBackupContent"), "@xml/backup_rules")
        legacy = ET.parse(ROOT / "app/src/main/res/xml/backup_rules.xml").getroot()
        self.assertEqual(legacy.tag, "full-backup-content")
        self.assertFalse(legacy.findall("include"))
        self.assertEqual({e.get("domain") for e in legacy.findall("exclude") if e.get("path") == "."}, domains)


if __name__ == "__main__":
    unittest.main()
