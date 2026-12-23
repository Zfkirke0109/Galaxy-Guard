import csv
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unicodedata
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
        meta = json.loads((seed / "provenance.json").read_text("utf-8"))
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


def evidence(source, evidence_id, category, strength="exact-hash", explanation=None, review=None, confirmed=False):
    """One piece of a report's evidence, as ScanReport v3 carries it."""
    return {"source": source, "evidence_id": evidence_id, "strength": strength, "category": category,
            "explanation": explanation, "review": review, "confirmed": confirmed}


def shipped_revision():
    from tools import check_rules
    return check_rules.read((ROOT / "rules/rules.json").read_bytes())["revision"]


class ReportParityTests(unittest.TestCase):
    """tools/scan.py reports the engine's ScanReport v3 (docs/Execution_Plan.md section 5) under `report`."""
    ENGINE = ROOT / "engine/src/main/java/com/zfkirke0109/threatscanner/engine/report"
    POLICY = ROOT / "engine/src/main/java/com/zfkirke0109/threatscanner/engine/policy"

    def engine_constants(self, name, package=None):
        """The constants of the first enum declared in the engine's `name`.java."""
        import re
        text = ((package or self.ENGINE) / f"{name}.java").read_text(encoding="utf-8")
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
        # Issue 10.3: a report's flags are the names of the engine's Decision.Flag.
        self.assertLessEqual(set(scan.FLAGS), self.engine_constants("Decision", self.POLICY))
        self.assertIn("DISAGREEMENT", self.engine_constants("Decision", self.POLICY))
        # Issue 10.4: a rule that an independent reviewer promoted makes a file high confidence on the host too.
        self.assertIn("HIGH_CONFIDENCE", scan.VERDICTS)

    def test_the_decision_orders_evidence_as_the_engine_does(self):
        """Issue 10.4: evidence is sorted by kind, most specific first, then category, in the engine's enum order."""
        import re
        kinds = re.findall(r'^    [A-Z_]+\("([a-z-]+)", (\d+)\)', (self.POLICY / "Kind.java").read_text(encoding="utf-8"),
                           re.M)
        self.assertEqual([k for k, _ in kinds], list(scan.KINDS))
        self.assertEqual({k: int(n) for k, n in kinds}, scan.SPECIFICITY)
        categories = re.findall(r'^    [A-Z_]+\("([a-z-]+)"\)', (self.POLICY / "Category.java").read_text(encoding="utf-8"),
                                re.M)
        self.assertEqual(categories, list(scan.CATEGORIES))

    def test_report_schema_matches_engine(self):
        import re
        text = (self.ENGINE / "ScanReport.java").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"public static final int SCHEMA = (\d+);", text), [str(scan.REPORT_SCHEMA)])

    def test_report_parity_fields(self):
        fixture = ROOT / "fixtures/self-test.txt"
        marker = scan.scan_file(fixture)
        # Legacy fields keep their meaning; README and Verification examples stay valid.
        self.assertEqual((marker["outcome"], marker["coverage"]), ("TEST_MARKER", "whole_file_hash"))
        self.assertEqual(marker["report"], {
            "schema": 3, "verdict": "SELF_TEST", "coverage": "COMPLETE", "reason": None,
            "sha256": scan.MARKER, "bytes_read": fixture.stat().st_size, "database": self.seed_database(),
            "evidence": [evidence("project-self-test", "self-test-v1", "test-marker")], "flags": [],
            "rules": shipped_revision()})
        ordinary = scan.scan_file(ROOT / "fixtures/ordinary.txt")["report"]
        self.assertEqual((ordinary["verdict"], ordinary["coverage"], ordinary["reason"], ordinary["evidence"],
                          ordinary["flags"], ordinary["rules"]),
                         ("NO_KNOWN_MATCH", "COMPLETE", None, [], [], shipped_revision()))
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "listed.bin"
            sample.write_bytes(b"harmless listed fixture")
            digest = hashlib.sha256(sample.read_bytes()).hexdigest()
            build_feed.build(csv_bytes(digest), REV, DATE, Path(tmp) / "seed")
            listed = scan.scan_file(sample, Path(tmp) / "seed")
        self.assertEqual(listed["outcome"], "SOURCE_LISTED")
        self.assertEqual(listed["report"], {
            "schema": 3, "verdict": "REVIEW", "coverage": "COMPLETE", "reason": None, "sha256": digest,
            "bytes_read": 23, "database": {"source": "echap", "revision": REV, "source_date": DATE,
                                           "count": 1, "generation": 1},
            "evidence": [evidence("echap", digest, "surveillance-associated")], "flags": [],
            "rules": shipped_revision()})

    def test_a_listed_marker_is_a_disagreement(self):
        """Issue 10.1, as the engine decides it: both sides are evidence, the source's record first."""
        fixture = ROOT / "fixtures/self-test.txt"
        with tempfile.TemporaryDirectory() as tmp:
            build_feed.build(csv_bytes(scan.MARKER), REV, DATE, Path(tmp) / "seed")
            result = scan.scan_file(fixture, Path(tmp) / "seed")
        self.assertEqual(result["outcome"], "SOURCE_LISTED")
        self.assertEqual((result["report"]["verdict"], result["report"]["coverage"]), ("REVIEW", "COMPLETE"))
        self.assertEqual(result["report"]["evidence"], [
            evidence("echap", scan.MARKER, "surveillance-associated"),
            evidence("project-self-test", "self-test-v1", "test-marker")])
        # Issue 10.3: and the report says so, as the engine's does.
        self.assertEqual(result["report"]["flags"], ["DISAGREEMENT"])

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

    def test_rules_are_evidence_in_a_files_report(self):
        """Issue 10.4: the rule set is read through tools/check_rules.py, and a rule that matches is evidence, with
        its explanation and review; the report names the revision checked."""
        ordinary = ROOT / "fixtures/ordinary.txt"
        digest = hashlib.sha256(ordinary.read_bytes()).hexdigest()
        review = {"reviewer": "lab-reviewer", "group": "independent-lab", "date": "2026-11-30", "promotes": True}
        rule = {"id": "lab-77", "version": 2, "kind": "exact-hash", "category": "malware",
                "explanation": "Sends text messages without asking.", "source": "lab", "group": "lab",
                "review": review, "match": {"sha256": digest}}
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "rules.json"
            rules.write_text(json.dumps({"format": "ats-rules-v1", "revision": 9, "rules": [rule]}), encoding="ascii")
            report = scan.scan_file(ordinary, rules=rules)["report"]
            self.assertEqual((report["verdict"], report["rules"], report["flags"]), ("HIGH_CONFIDENCE", 9, []))
            self.assertEqual(report["evidence"], [evidence("lab", "lab-77:v2", "malware",
                                                           explanation="Sends text messages without asking.",
                                                           review=review, confirmed=True)])
            # From 00:00 UTC on its expiry date the rule matches nothing.
            rule["expires"] = "2027-01-15"
            rules.write_text(json.dumps({"format": "ats-rules-v1", "revision": 10, "rules": [rule]}), encoding="ascii")
            self.assertEqual(scan.scan_file(ordinary, rules=rules, now=1_799_971_199_999)["report"]["verdict"],
                             "HIGH_CONFIDENCE")
            late = scan.scan_file(ordinary, rules=rules, now=1_799_971_200_000)["report"]
            self.assertEqual((late["verdict"], late["evidence"], late["rules"]), ("NO_KNOWN_MATCH", [], 10))

    def test_a_rule_set_that_cannot_be_read_stamps_no_verdict(self):
        """A file checked against rules that could not be read has no verdict: the scan fails closed."""
        ordinary = ROOT / "fixtures/ordinary.txt"
        size = ordinary.stat().st_size
        with tempfile.TemporaryDirectory() as tmp:
            refused = Path(tmp) / "refused.json"
            refused.write_text('{"format": "ats-rules-v1", "revision": 0, "rules": []}', encoding="ascii")
            too_long = Path(tmp) / "too-long.json"
            empty = b'{"format":"ats-rules-v1","revision":1,"rules":[]}'
            too_long.write_bytes(empty + b" " * (1 << 20))
            for rules in (refused, too_long, Path(tmp) / "missing.json"):
                with self.subTest(rules=rules.name):
                    self.assert_stopped(scan.scan_file(ordinary, rules=rules), "DATABASE_UNAVAILABLE", size)

    def assert_stopped(self, result, reason, bytes_read):
        self.assertEqual(result["coverage"], "incomplete")
        self.assertNotIn("outcome", result)
        self.assertEqual(result["report"], {
            "schema": 3, "verdict": "NONE", "coverage": "INCOMPLETE", "reason": reason, "sha256": None,
            "bytes_read": bytes_read, "database": None, "evidence": [], "flags": [], "rules": None})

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


class DecisionVectorTests(unittest.TestCase):
    """Issue 10.4: tools/scan.py decides a file as the engine's EvidencePolicy does. Each rule set in
    tests/decision-vectors has a .txt beside it with cases, a fixture, whether the database lists it and the time,
    and the report expected for each, written by hand. ScanReportTest holds the engine to the same files."""
    VECTORS = ROOT / "tests/decision-vectors"

    @staticmethod
    def lines(verdict, evidence, flags, rules):
        """The report as canonical lines, the same as ScanReportTest writes them."""
        out = [f"{verdict} flags={','.join(flags) or '-'} rules={rules}"]
        for e in evidence:
            r = e["review"]
            review = "-" if r is None else "/".join(
                (r["reviewer"], r["group"], r["date"], "promotes" if r["promotes"] else "holds"))
            out.append(f"evidence {e['source']} {e['evidence_id']} {e['strength']} {e['category']} review={review} "
                       f"confirmed={'yes' if e['confirmed'] else 'no'}"
                       + ("" if e["explanation"] is None else f" explanation={e['explanation']}"))
        return out

    @staticmethod
    def cases(path):
        """The cases in a .txt: each `case FIXTURE listed|unlisted NOW` line, then the lines of its report."""
        cases = []
        for line in path.read_text(encoding="ascii").splitlines():
            if line.startswith("#"):
                continue
            if line.startswith("case "):
                _, fixture, listed, now = line.split(" ")
                cases.append((fixture, {"listed": True, "unlisted": False}[listed], int(now), []))
            else:
                cases[-1][3].append(line)
        return cases

    def test_vectors_decide_as_the_engine_decides(self):
        from tools import check_rules
        paths = sorted(self.VECTORS.glob("*.json"))
        self.assertGreaterEqual(len(paths), 7)
        count = 0
        for path in paths:
            rule_set = check_rules.read(path.read_bytes())
            for fixture, listed, now, expected in self.cases(path.with_suffix(".txt")):
                with self.subTest(vector=path.name, fixture=fixture, listed=listed, now=now):
                    digest = hashlib.sha256((ROOT / fixture).read_bytes()).hexdigest()
                    verdict, evidence, flags = scan.decide(digest, listed, rule_set, now)
                    self.assertEqual(self.lines(verdict, evidence, flags, rule_set["revision"]), expected)
                    count += 1
        self.assertGreaterEqual(count, 20)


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

    def test_download_enforces_byte_and_time_budgets(self):
        # The seconds budget bounds the whole transfer, not only each socket read.
        class Reply(io.BytesIO):
            reads = 0

            def read(self, size=-1):
                Reply.reads += 1
                return super().read(min(size, 4))

        class Opener:
            def __init__(self, body):
                self.body = body

            def open(self, request, timeout):
                self.timeout = timeout
                return Reply(self.body)

        clock = iter(range(0, 1000, 10))
        with patch.object(build_feed, "build_opener", lambda *handlers: Opener(b"x" * 64)), \
                patch.object(build_feed.time, "monotonic", lambda: next(clock)):
            with self.assertRaisesRegex(ValueError, "time budget"):
                build_feed.download("https://example.invalid/", 1024, 25)
        with patch.object(build_feed, "build_opener", lambda *handlers: Opener(b"x" * 64)):
            self.assertEqual(build_feed.download("https://example.invalid/", 64, 25), b"x" * 64)
            with self.assertRaisesRegex(ValueError, "input budget"):
                build_feed.download("https://example.invalid/", 63, 25)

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
        def fake(url, cap, timeout):
            calls.append(url)
            return metadata if len(calls) == 1 else csv_bytes(A)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "new"
            with patch.object(sys, "argv", ["builder", "--latest", "--out", str(dest)]), \
                    patch.object(build_feed, "download", side_effect=fake), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(build_feed.main(), 0)
            self.assertEqual(calls, [build_feed.API + "master", build_feed.RAW + "/" + REV + "/samples.csv"])
            self.assertEqual(json.loads(out.getvalue())["state"], "changed")
            self.assertEqual(scan.look_up(A, dest)["outcome"], "SOURCE_LISTED")

    def test_upstream_failure_leaves_no_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "new"
            with patch.object(sys, "argv", ["builder", "--latest", "--out", str(dest)]), \
                    patch.object(build_feed, "download", return_value=b"[]"), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(build_feed.main(), 1)
            self.assertEqual(json.loads(out.getvalue())["state"], "failed")
            self.assertFalse(dest.exists())


def metadata(revision, date):
    return json.dumps([{"sha": revision, "commit": {"committer": {"date": date}}}]).encode()


class SourceLedgerTests(unittest.TestCase):
    """Issue 04: source registry, poll record, diff against the promoted set, gates and withdrawals."""
    DIGESTS = [f"{i:064x}" for i in range(1, 41)]

    def promote(self, tmp, digests, revision=REV, date=DATE):
        path = Path(tmp) / "promoted"
        build_feed.build(csv_bytes(*digests), revision, date, path)
        return path

    def poll(self, tmp, name, promoted, responses, withdrawals=None, extra=()):
        """Runs one scheduled poll with a fake transport. Returns (exit code, poll record, URLs, candidate)."""
        calls = []
        def fake(url, cap, timeout):
            calls.append(url)
            reply = responses[len(calls) - 1]
            if isinstance(reply, Exception):
                raise reply
            return reply
        out, record = Path(tmp) / name, Path(tmp) / (name + ".poll.json")
        args = ["builder", "--latest", "--out", str(out), "--promoted", str(promoted), "--poll", str(record)]
        if withdrawals is not None:
            path = Path(tmp) / (name + ".withdrawals.json")
            path.write_text(json.dumps({"schema": 1, "withdrawals": withdrawals}), encoding="utf-8")
            args += ["--withdrawals", str(path)]
        with patch.object(sys, "argv", args + list(extra)), patch.object(build_feed, "download", side_effect=fake), \
                redirect_stdout(io.StringIO()) as printed:
            code = build_feed.main()
        poll = json.loads(record.read_text(encoding="utf-8"))
        self.assertEqual(json.loads(printed.getvalue()), poll)
        return code, poll, calls, out

    def test_source_registry_rejects_unapproved_source(self):
        registry = build_feed.load_sources()
        self.assertEqual(sorted(k for k, v in registry.items() if v["enabled"]), ["echap"])
        self.assertEqual(build_feed.require_source(registry, "echap")["parser"], "echap-samples-csv-v1")
        for name in ("malwarebazaar", "unknown-source"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                build_feed.require_source(registry, name)
        shipped = json.loads((ROOT / "publisher/sources.json").read_text(encoding="utf-8"))
        cases = {
            "unknown field": lambda e: e.update(extra=1),
            "missing field": lambda e: e.pop("license"),
            "budget over hard cap": lambda e: e["budgets"].update(bytes=build_feed.MAX_BYTES + 1),
            "boolean budget": lambda e: e["budgets"].update(rows=True),
            "unsupported parser": lambda e: e.update(parser="html-scraper"),
            "bad review date": lambda e: e["terms_review"].update(date="soon"),
            "duplicate id": None,
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sources.json"
            for label, change in cases.items():
                data = json.loads(json.dumps(shipped))
                if change is None:
                    data["sources"].append(data["sources"][0])
                else:
                    change(data["sources"][0])
                path.write_text(json.dumps(data), encoding="utf-8")
                with self.subTest(label), self.assertRaises(ValueError):
                    build_feed.load_sources(path)
            # A disabled source is refused before any network access.
            argv = ["builder", "--latest", "--source", "malwarebazaar", "--out", str(Path(tmp) / "c")]
            with patch.object(sys, "argv", argv), patch.object(build_feed, "download") as net, \
                    redirect_stdout(io.StringIO()), patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                build_feed.main()
            net.assert_not_called()
            self.assertFalse((Path(tmp) / "c").exists())

    def test_unchanged_source_records_successful_poll(self):
        with tempfile.TemporaryDirectory() as tmp:
            promoted = self.promote(tmp, [A, B])
            code, poll, calls, out = self.poll(tmp, "same", promoted, [metadata(REV, DATE)])
            self.assertEqual(code, 0)
            self.assertEqual(calls, [build_feed.API + "master"])  # the CSV is not fetched again
            self.assertEqual({k: poll[k] for k in ("schema", "source", "state", "source_revision",
                                                    "source_commit_utc", "candidate", "gates")},
                             {"schema": 1, "source": "echap", "state": "unchanged", "source_revision": REV,
                              "source_commit_utc": DATE, "candidate": None, "gates": None})
            datetime_checked = poll["checked_at_utc"]
            self.assertRegex(datetime_checked, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
            self.assertFalse(out.exists())

    def test_source_rollback_and_withdrawal(self):
        rev2, rev3, rev4, rev5 = "b" * 40, "c" * 40, "d" * 40, "e" * 40
        later = "2026-11-01T00:00:00Z"
        new = "f" * 64
        old = self.DIGESTS
        with tempfile.TemporaryDirectory() as tmp:
            promoted = self.promote(tmp, old)
            # Changed revision: 2 of 40 removed (5 %) and 1 added stays within the gates.
            code, poll, calls, out = self.poll(tmp, "changed", promoted,
                                               [metadata(rev2, later), csv_bytes(*old[2:], new)])
            self.assertEqual((code, poll["state"], poll["source_revision"], poll["source_commit_utc"]),
                             (0, "changed", rev2, later))
            self.assertEqual(poll["candidate"], str(out))
            self.assertEqual(poll["gates"], {"review_required": False, "reasons": []})
            diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
            self.assertEqual((diff["added"], diff["removed"], diff["withdrawn"]), ([new], old[:2], []))
            self.assertEqual((diff["baseline"]["count"], diff["candidate"]["count"]), (40, 39))
            # Rollback upstream: 3 of 40 removed (7.5 %) needs review.
            code, poll, _, out = self.poll(tmp, "rollback", promoted, [metadata(rev3, later), csv_bytes(*old[3:])])
            self.assertEqual((code, poll["state"]), (0, "changed"))
            self.assertEqual(poll["gates"], {"review_required": True, "reasons": ["removals_over_5_percent"]})
            # Sharp growth: 40 -> 51 records (27.5 %) needs review.
            grown = old + [f"{i:064x}" for i in range(100, 111)]
            _, poll, _, _ = self.poll(tmp, "growth", promoted, [metadata(rev4, later), csv_bytes(*grown)])
            self.assertEqual(poll["gates"]["reasons"], ["count_change_over_25_percent"])
            # Unreachable source: a failed poll keeps the last good revision and leaves no candidate.
            code, poll, _, out = self.poll(tmp, "offline", promoted, [OSError("network unreachable")])
            self.assertEqual((code, poll["state"], poll["source_revision"], poll["source_commit_utc"]),
                             (1, "failed", REV, DATE))
            self.assertIsNone(poll["candidate"])
            self.assertIn("network unreachable", poll["error"])
            self.assertFalse(out.exists())
            # Single-record withdrawal: only that source's record goes; another source's withdrawal does not apply.
            withdrawals = [
                {"source": "echap", "sha256": old[0], "reason": "benign collision confirmed", "reviewer": "qa",
                 "time": "2026-11-02T00:00:00Z"},
                {"source": "other-source", "sha256": old[1], "reason": "other source only", "reviewer": "qa",
                 "time": "2026-11-02T00:00:00Z"},
            ]
            code, poll, _, out = self.poll(tmp, "withdrawn", promoted, [metadata(rev5, later), csv_bytes(*old)],
                                           withdrawals)
            self.assertEqual((code, poll["state"], poll["gates"]), (0, "changed",
                                                                    {"review_required": False, "reasons": []}))
            meta = json.loads((out / "provenance.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["unique_hashes"], 39)
            self.assertEqual(meta["withdrawals"], [withdrawals[0]])
            self.assertEqual(scan.look_up(old[0], out)["outcome"], "NO_KNOWN_MATCH")
            self.assertEqual(scan.look_up(old[1], out)["outcome"], "SOURCE_LISTED")
            diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
            self.assertEqual((diff["removed"], diff["withdrawn"]), ([old[0]], [old[0]]))

    def test_withdrawal_file_is_validated(self):
        good = {"source": "echap", "sha256": A, "reason": "r", "reviewer": "qa", "time": DATE}
        bad = [dict(good, sha256="x" * 64), dict(good, reason=" "), dict(good, time="yesterday"),
               {k: v for k, v in good.items() if k != "reviewer"}]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "w.json"
            for entries in [[entry] for entry in bad] + [[good, good]]:
                path.write_text(json.dumps({"schema": 1, "withdrawals": entries}), encoding="utf-8")
                with self.subTest(entries=entries), self.assertRaises(ValueError):
                    build_feed.load_withdrawals(path)
        self.assertEqual(build_feed.load_withdrawals(), [])

    def test_replay_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = build_feed.build(csv_bytes(B, A), REV, DATE, Path(tmp) / "one")
            second = build_feed.build(csv_bytes(B, A), REV, DATE, Path(tmp) / "two")
            for name in build_feed.FILES:
                self.assertEqual((Path(tmp) / "one" / name).read_bytes(), (Path(tmp) / "two" / name).read_bytes(),
                                 name)
            self.assertEqual(first, second)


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


def elf64(*loads, machine=183):
    """A minimal little-endian ELF64 shared object with the given (offset, vaddr, align) PT_LOAD headers."""
    import struct
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 3, machine, 1, 0, 64, 0, 0, 64, 56, len(loads), 0, 0, 0)
    phdrs = b"".join(struct.pack("<IIQQQQQQ", 1, 5, off, vaddr, vaddr, 16, 16, align) for off, vaddr, align in loads)
    return header + phdrs


class ElfAlignmentTests(unittest.TestCase):
    def check(self, data):
        from tools import check_elf_alignment
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "libx.so"
            path.write_bytes(data)
            return check_elf_alignment.check(path)

    def test_16k_aligned_load_segments_pass(self):
        result = self.check(elf64((0, 0, 0x4000), (0x4000, 0x8000, 0x4000)))
        self.assertEqual((result["ok"], result["min_align"], result["loads"]), (True, 0x4000, 2))

    def test_4k_alignment_fails(self):
        result = self.check(elf64((0, 0, 0x4000), (0x1000, 0x5000, 0x1000)))
        self.assertFalse(result["ok"])
        self.assertEqual(result["min_align"], 0x1000)

    def test_offset_and_address_must_agree_modulo_alignment(self):
        self.assertFalse(self.check(elf64((0, 0, 0x4000), (0x4100, 0x8000, 0x4000)))["ok"])

    def test_not_an_elf64_little_endian_file(self):
        for data in (b"", b"MZ" + bytes(62), elf64((0, 0, 0x4000))[:20]):
            with self.subTest(data=data[:4]), self.assertRaises(ValueError):
                self.check(data)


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

    def test_ci_runs_the_app_unit_tests_and_builds_the_device_tests(self):
        # ScanControllerTest runs on the JVM and DocumentScanTest must at least compile on every push.
        workflow = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        gradle = next(line for line in workflow.splitlines() if "gradlew" in line)
        for task in (":engine:check", ":update:test", ":app:testDebugUnitTest", ":app:assembleDebug",
                     ":app:assembleDebugAndroidTest", ":app:lintDebug"):
            self.assertIn(task + " ", gradle + " ", task)

    def test_ci_checks_and_keeps_the_apk_of_each_channel(self):
        # Issue 08.3: the base and inventory channels are product flavors, each with its own APK path. CI checks
        # both for 16 KiB pages (zipalign fails on a missing file) and keeps both, each with its instrumented tests,
        # which the emulator job installs (issue 13.6).
        workflow = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        zipalign = [line for line in workflow.splitlines() if "zipalign" in line and " -c -P 16 4 " in line]
        upload = workflow[workflow.index("actions/upload-artifact"):]
        upload = upload[:upload.index("\n      - ")]
        for channel in ("base", "inventory"):
            apk = f"app/build/outputs/apk/{channel}/debug/app-{channel}-debug.apk"
            self.assertEqual(len([line for line in zipalign if line.endswith(" " + apk)]), 1, apk)
            self.assertIn(apk, upload)
            self.assertIn(f"app/build/outputs/apk/androidTest/{channel}/debug/app-{channel}-debug-androidTest.apk", upload)
        self.assertEqual(len(zipalign), 2)
        self.assertNotIn("apk/debug/app-debug.apk", workflow)

    def test_every_ci_action_is_pinned_by_commit(self):
        # A tag can be moved to other code; a commit cannot. The comment names the release that the commit was.
        import re
        workflows = sorted((ROOT / ".github/workflows").iterdir())
        self.assertEqual(["android.yml", "daily-candidate.yml", "dependency-scan.yml", "release-candidate.yml"], [path.name for path in workflows])
        for path in workflows:
            text = path.read_text(encoding="utf-8")
            used = re.findall(r"^\s*(?:-\s+)?uses:\s*(.*)$", text, re.M)
            self.assertEqual(text.count("uses:"), len(used), path.name)
            for action in used:
                self.assertRegex(action, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40} # \S", path.name)

    def test_no_workflow_holds_a_secret_or_may_write(self):
        # Signing keys, the production feed and publication are the maintainer's: CI reads the repository and keeps
        # what it made as an artifact. A checkout leaves no token behind for the steps after it.
        for path in sorted((ROOT / ".github/workflows").iterdir()):
            text = path.read_text(encoding="utf-8")
            with self.subTest(path.name):
                self.assertEqual(1, text.count("permissions:"))
                self.assertIn("\npermissions:\n  contents: read\n", text)
                for word in ("secrets.", "secrets:", "github.token", "GITHUB_TOKEN", ": write", "write-all", "pull_request_target", "gh release", "apksigner sign", "environment:"):
                    self.assertNotIn(word, text)
                self.assertEqual(text.count("actions/checkout@"), text.count("persist-credentials: false"))

    def test_a_release_candidate_is_built_twice_and_compared(self):
        # Issue 14.7: only by hand, on two machines and at two paths, so that nothing but the commit can decide the
        # bytes. The third job checks what the two built against the release contract, for both channels.
        import re
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(encoding="utf-8")
        self.assertIn("\non: workflow_dispatch\n", workflow)
        build, compare = workflow.split("\n  compare:\n")
        paths = re.findall(r"^          - \{ build: (\w+), path: (\S+), zone: (\S+) \}$", build, re.M)
        self.assertEqual(["first", "second"], [name for name, _, _ in paths])
        for differing in zip(*paths):
            self.assertEqual(2, len(set(differing)), differing)
        self.assertNotEqual(*(len(path) for _, path, _ in paths))
        self.assertIn("          path: ${{ matrix.path }}\n", build)
        self.assertIn("        working-directory: ${{ matrix.path }}\n", build)
        self.assertIn("          TZ: ${{ matrix.zone }}\n", build)
        self.assertIn("        run: bash gradlew --no-daemon --no-build-cache :app:assembleBaseRelease :app:assembleInventoryRelease\n", build)
        self.assertNotIn("cache", build.replace("--no-build-cache", ""), "neither build takes anything from an earlier one")
        self.assertTrue(compare.startswith("    needs: build\n"))
        for channel in ("base", "inventory"):
            name = f"app-{channel}-release-unsigned.apk"
            self.assertIn(f"python3 tools/check_release_apk.py --channel {channel} --same-as builds/build-second/{name} builds/build-first/{name}\n", compare)
        self.assertLess(compare.index("--channel inventory"), compare.index("actions/upload-artifact"), "only APKs that passed are kept")
        self.assertIn("python3 tools/third_party.py --sbom candidate/bom.cdx.json ", compare)
        self.assertIn("sha256sum", compare)
        self.assertNotIn("continue-on-error", workflow)
        self.assertNotIn("if:", workflow)

    def test_known_vulnerabilities_are_asked_for_every_week_and_when_a_lock_changes(self):
        import re
        workflow = (ROOT / ".github/workflows/dependency-scan.yml").read_text(encoding="utf-8")
        self.assertRegex(workflow, r"(?m)^    - cron: '\d+ \d+ \* \* [0-6]'$")
        self.assertIn("\n        run: python3 tools/osv_scan.py\n", workflow)
        from tools import osv_scan
        for name in (*osv_scan.GRADLE_LOCKS, osv_scan.CARGO_LOCK, osv_scan.REQUIREMENTS, osv_scan.ANSWERS):
            self.assertEqual(2, len(re.findall(rf"(?m)^      - {re.escape(name)}$", workflow)), name)

    def test_ci_runs_the_instrumented_suites_on_emulators(self):
        # Issue 13.6: the Android versions that docs/Android_and_Release.md names, and 16 KiB pages for the native
        # library. Each emulator runs both channels' suites from this run's APKs, and keeps what they reported.
        import re
        workflow = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        self.assertEqual(1, workflow.count("\n  emulator:\n"), "one emulator job")
        build, job = workflow.split("\n  emulator:\n")
        self.assertEqual(["28;default", "30;default", "33;default", "37.0;default", "37.0;google_apis_ps16k"],
                         re.findall(r"system-images;android-(\S+?);x86_64", job))
        self.assertTrue(job.startswith("    needs: build\n"), "the emulators need the APKs that the build job made")
        self.assertIn("\n      fail-fast: false\n", job, "one Android version's failure hides no other's result")
        kept = re.search(r"actions/upload-artifact@.*?\n          name: (\S+)\n", build, re.S).group(1)
        taken = re.search(r"actions/download-artifact@.*?\n          name: (\S+)\n          path: (\S+)\n", job, re.S)
        self.assertEqual((kept, "app/build/outputs/apk"), taken.groups())
        # Without KVM an emulator is too slow for the tests' limits: it must refuse to start, not fall back.
        self.assertIn(" -accel on ", job)
        # Each channel's suites are a step of their own, without the harness, whose numbers an emulator cannot give. A
        # suite that fails fails the job and does not keep the other channel's from running.
        for channel in ("base", "inventory"):
            self.assertEqual(1, len(re.findall(rf"^        run: python3 tools/device_check\.py --suite suites --channel {channel} "
                                               rf"--out build/device-check/{channel}\.json --timeout \d+$", job, re.M)), channel)
        self.assertEqual(2, job.count("device_check.py"))
        self.assertIn("        if: ${{ !cancelled() && steps.boot.outcome == 'success' }}\n"
                      "        run: python3 tools/device_check.py --suite suites --channel inventory ", job)
        self.assertNotIn("continue-on-error", workflow)
        # Some adb commands, logcat among them, wait for a device without end: outside the bounded boot step, each has a
        # limit of its own.
        boot, *later = job[job.index("        id: boot\n"):].split("\n      - ")
        self.assertRegex(boot, r"\A        id: boot\n        timeout-minutes: \d+\n")
        # The suites' screens open only on a phone that is awake and unlocked, and they run for minutes.
        started = boot[boot.index("sys.boot_completed"):]
        self.assertRegex(started, r'(?m)^          "\$ANDROID_HOME/platform-tools/adb" shell svc power stayon true$')
        self.assertRegex(started, r'(?m)^          "\$ANDROID_HOME/platform-tools/adb" shell wm dismiss-keyguard$')
        for step in later:
            for line in step.splitlines():
                if "platform-tools/adb" in line:
                    self.assertRegex(line, r'run: timeout \d+ "\$ANDROID_HOME/platform-tools/adb" ')
        self.assertEqual(1, sum("platform-tools/adb" in step for step in later), "the device's log is kept")
        upload = job[job.index("actions/upload-artifact") - 200:]
        self.assertIn("!cancelled()", upload.split("uses:")[0])
        self.assertIn("path: build/device-check", upload)

    def test_ci_checks_the_test_apk_templates(self):
        # Issue 09.4: the identity tests sign copies of unsigned templates that aapt2 compiles from manifests. CI
        # rebuilds them once the SDK is installed and fails if a committed template differs from its manifest.
        import importlib.util
        spec = importlib.util.spec_from_file_location("make_test_apks", ROOT / "tools/make_test_apks.py")
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        templates = ROOT / "app/src/test/resources/apk"
        self.assertEqual(sorted(tool.APKS), sorted(path.name for path in templates.glob("*.apk")))
        for apk, (manifest, min_sdk) in tool.APKS.items():
            self.assertTrue((templates / manifest).is_file(), manifest)
            self.assertGreaterEqual(min_sdk, 28, apk)
        workflow = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        check = workflow.index("run: python3 tools/make_test_apks.py --check")
        self.assertLess(workflow.index('"build-tools;36.0.0"'), check)
        self.assertLess(check, workflow.index("gradlew"))

    def test_ci_checks_tuf_vectors_against_the_reference(self):
        # Without python-tuf the reference tests skip; CI installs the hash-locked set and makes a skip fail.
        workflow = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        self.assertIn("--require-hashes --no-deps -r publisher/release/requirements.txt", workflow)
        self.assertIn("TUF_REFERENCE_REQUIRED=1", workflow)
        self.assertRegex(workflow, r'(?m)^          TUF_REFERENCE_REQUIRED=1 "\$RUNNER_TEMP/tuf/bin/python" -m unittest tests\.test_tuf_vectors tests\.test_sign_feed tests\.test_withdrawal_drill -v$')

    def test_the_documented_checks_include_what_needs_python_tuf(self):
        # tools/verify.py skips these tests without python-tuf. Four of them once failed for two weeks, and only CI showed it.
        import re
        needing = sorted(f"tests.{path.stem}" for path in (ROOT / "tests").glob("test_*.py")
                         if 'os.environ.get("TUF_REFERENCE_REQUIRED")' in path.read_text(encoding="utf-8") and path.name != "test_reference.py")
        self.assertIn("tests.test_sign_feed", needing)
        for name in (".github/workflows/android.yml", "docs/Android_and_Release.md"):
            with self.subTest(name):
                commands = re.findall(r"TUF_REFERENCE_REQUIRED=1 \S+ -m unittest((?: tests\.\w+)+)", (ROOT / name).read_text(encoding="utf-8"))
                self.assertEqual([needing], [sorted(command.split()) for command in commands])

    def test_ci_rehearses_the_withdrawal_of_a_wrong_record(self):
        # Issue 14.6: with python-tuf, and after the step that builds what the app's half of the drill needs.
        workflow = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        drill = workflow.index("""        run: '"$RUNNER_TEMP/tuf/bin/python" tools/withdrawal_drill.py --work "$RUNNER_TEMP/drill"'\n""")
        self.assertLess(workflow.index("publisher/release/requirements.txt"), drill)
        self.assertLess(workflow.index(":app:testDebugUnitTest"), drill)
        # Its own Gradle run finds the JDK 21 of GitHub's runners as the one before it does: through gradle.properties.
        self.assertIn("\norg.gradle.java.installations.fromEnv=JAVA_HOME_21_X64\n", (ROOT / "gradle.properties").read_text(encoding="utf-8"))
        self.assertNotIn("installations.fromEnv", workflow)

    def test_ci_runs_the_tuf_conformance_suite(self):
        # The upstream suite drives the bridge through ConformanceClient; its listed expected failures are strict.
        workflow = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        self.assertIn(":update:conformanceClient", workflow)
        self.assertRegex(workflow, r"uses: theupdateframework/tuf-conformance@[0-9a-f]{40} ")
        self.assertIn("entrypoint: update/build/conformance/tuf-bridge-client", workflow)
        lines = (ROOT / "update/conformance/tuf-bridge-client.xfails").read_text(encoding="utf-8").splitlines()
        names = [line for line in lines if line and not line.startswith("#")]
        self.assertTrue(names)
        self.assertEqual(len(names), len(set(names)))
        for name in names:
            self.assertRegex(name, r"^test_\w+(\[[^\]]+\])?$")

    def test_daily_workflow_keeps_every_poll_record(self):
        # The publisher writes poll.json itself, so a failed poll (exit 1) still leaves its record for review.
        workflow = (ROOT / ".github/workflows/daily-candidate.yml").read_text(encoding="utf-8")
        self.assertIn("--latest --out candidate --poll poll.json", workflow)
        self.assertNotIn("| tee", workflow)
        upload = workflow[workflow.index("actions/upload-artifact") - 200:]
        self.assertIn("!cancelled()", upload.split("uses:")[0])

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
        ns = "{http://schemas.android.com/apk/res/android}"
        tools = "{http://schemas.android.com/tools}"
        # The update client downloads signed data (issue 07). Library permissions are checked in the merged
        # manifest by MergedManifestPermissionsTest.
        uses = manifest.findall("uses-permission")
        self.assertEqual([p.get(ns + "name") for p in uses if p.get(tools + "node") is None],
                         ["android.permission.INTERNET"])
        # WorkManager's foreground service and its permission are removed: no worker runs in the foreground.
        self.assertEqual([p.get(ns + "name") for p in uses if p.get(tools + "node") == "remove"],
                         ["android.permission.FOREGROUND_SERVICE"])
        self.assertEqual([(c.get(ns + "name"), c.get(tools + "node")) for c in manifest.findall("application/service")],
                         [("androidx.work.impl.foreground.SystemForegroundService", "remove")])
        for path in (ROOT / "app/src/main/res").rglob("*.xml"):
            ET.parse(path)
        self.assertEqual(manifest.find("application").get(ns + "allowBackup"), "false")
        self.assertEqual(manifest.find("application/activity").get(ns + "exported"), "true")

    def test_only_the_inventory_channel_requests_broad_package_visibility(self):
        # Issue 08.3. Google Play allows QUERY_ALL_PACKAGES for antivirus apps after a Permissions Declaration Form,
        # so only the optional inventory channel requests it. The base channel, the default, does without, and its
        # checks of installed apps state that they cover only the apps Android shows it.
        import re
        ns = "{http://schemas.android.com/apk/res/android}"
        tools = "{http://schemas.android.com/tools}"
        build = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertTrue('flavorDimensions += "channel"' in build, "app/build.gradle.kts has no channel dimension")
        self.assertTrue(re.search(r'create\("base"\) \{\s*dimension = "channel"\s*isDefault = true\s*\}', build),
                        "the base channel is not the default flavor")
        self.assertTrue(re.search(r'create\("inventory"\) \{\s*dimension = "channel"\s*\}', build),
                        "there is no inventory flavor")
        requested = {}
        for path in sorted((ROOT / "app/src").glob("*/AndroidManifest.xml")):
            uses = ET.parse(path).getroot().iter("uses-permission")
            requested[path.parent.name] = [p.get(ns + "name") for p in uses if p.get(tools + "node") is None]
        # The inventory manifest adds this one permission and nothing else.
        inventory = ET.parse(ROOT / "app/src/inventory/AndroidManifest.xml").getroot()
        self.assertEqual([child.tag for child in inventory], ["uses-permission"])
        self.assertEqual(requested.pop("inventory"), ["android.permission.QUERY_ALL_PACKAGES"])
        for source_set, names in requested.items():
            self.assertNotIn("android.permission.QUERY_ALL_PACKAGES", names, source_set)

    def test_fixture_providers_are_debug_only_and_guarded(self):
        # Instrumented tests read scripted documents, and a folder tree (issue 13.4), through a real ContentResolver.
        import re
        ns = "{http://schemas.android.com/apk/res/android}"
        for path in sorted((ROOT / "app/src").glob("*/AndroidManifest.xml")):
            if path.parent.name != "debug":
                names = [element.get(ns + "name") or "" for element in ET.parse(path).getroot().iter()]
                self.assertEqual([n for n in names if re.fullmatch(r"(?:.*\.)?Fixture(?:Tree)?Provider", n)], [], path.parent.name)
        # The debug manifest adds these two providers and nothing else. Each is compared whole and may have no children: an
        # intent filter, a path permission or a separate read permission would let another app in.
        debug = ET.parse(ROOT / "app/src/debug/AndroidManifest.xml").getroot()
        self.assertEqual([child.tag for child in debug], ["application"])
        application = debug.find("application")
        self.assertEqual(application.attrib, {})
        self.assertEqual([(child.tag, child.attrib, list(child)) for child in application], [
            ("provider", {
                ns + "name": ".FixtureProvider",
                ns + "authorities": "${applicationId}.fixtures",
                ns + "exported": "false",
            }, []),
            # Android requires a documents provider to be exported and to need MANAGE_DOCUMENTS, which only the system's
            # own documents UI holds.
            ("provider", {
                ns + "name": ".FixtureTreeProvider",
                ns + "authorities": "${applicationId}.fixturetree",
                ns + "exported": "true",
                ns + "grantUriPermissions": "true",
                ns + "permission": "android.permission.MANAGE_DOCUMENTS",
            }, []),
        ])
        # Their classes are in the debug source set and no other.
        source = ROOT / "app/src"
        classes = sorted(p.relative_to(source).as_posix() for p in source.rglob("*.kt")
                         if re.search(r"\bclass Fixture(?:Tree)?Provider\b", p.read_text(encoding="utf-8")))
        package = "debug/java/com/zfkirke0109/threatscanner"
        self.assertEqual(classes, [f"{package}/FixtureProvider.kt", f"{package}/FixtureTreeProvider.kt"])

    def test_the_tests_commit_without_the_key_and_the_hooks_of_whoever_runs_them(self):
        """Some tests commit to throwaway repositories. Someone's own git settings may sign every commit, with a key that
        asks for a passphrase, or run hooks that refuse one."""
        tests = ("test_device_check.DeviceCheckTest.test_a_checkout_with_uncommitted_changes_is_marked",
                 "test_release_rehearsal.RehearsalTest.test_a_commit_made_meanwhile_is_not_built",
                 "test_withdrawal_drill.WithdrawalDrillTest.test_changes_that_are_not_committed_are_recorded")  # skipped where python-tuf is missing
        with tempfile.TemporaryDirectory() as tmp:
            hook = Path(tmp, "hooks/pre-commit")
            hook.parent.mkdir()
            hook.write_text("#!/bin/sh\necho 'a hook of the person ran' >&2\nexit 1\n", encoding="utf-8")
            hook.chmod(0o755)
            for name, settings in (("key", "[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = /nonexistent/gpg\n"),
                                   ("hooks", f'[core]\n\thooksPath = "{hook.parent.as_posix()}"\n')):
                config = Path(tmp, name + ".gitconfig")
                config.write_text(settings, encoding="utf-8")
                for test in tests:
                    with self.subTest(settings=name, test=test.split(".")[0]):
                        result = subprocess.run([sys.executable, "-B", "-m", "unittest", "tests." + test], cwd=ROOT, capture_output=True, text=True,
                                                timeout=120, env={**os.environ, "GIT_CONFIG_GLOBAL": str(config)})
                        self.assertEqual(0, result.returncode, result.stderr[-1500:])

    def test_work_manager_initializes_on_demand(self):
        # The app supplies WorkManager's configuration (its worker factory) itself, so the library's startup
        # initializer is removed. A build without an update repository never starts WorkManager.
        ns = "{http://schemas.android.com/apk/res/android}"
        tools = "{http://schemas.android.com/tools}"
        main = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
        providers = main.findall("application/provider")
        self.assertEqual([p.get(ns + "name") for p in providers], ["androidx.startup.InitializationProvider"])
        self.assertEqual(providers[0].get(tools + "node"), "merge")
        self.assertEqual(providers[0].get(ns + "exported"), "false")
        self.assertEqual([(m.get(ns + "name"), m.get(tools + "node")) for m in providers[0].findall("meta-data")],
                         [("androidx.work.WorkManagerInitializer", "remove")])
        app = (ROOT / "app/src/main/java/com/zfkirke0109/threatscanner/ThreatScannerApp.kt").read_text(encoding="utf-8")
        self.assertIn("Configuration.Provider", app)

    def test_backup_and_device_transfer_exclude_app_data(self):
        # For apps targeting Android 12+, allowBackup="false" stops cloud backup but, on some manufacturers' devices,
        # not device-to-device transfer (developer.android.com, Auto Backup).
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


class RuleCheckTests(unittest.TestCase):
    """Issue 10.2: tools/check_rules.py reads ats-rules-v1 exactly as the engine's RuleSet does. Every vector in
    tests/rule-vectors has a .txt beside it: the summary lines of a valid set, or the message refusing an invalid one.
    RuleSetTest holds the engine to the same files."""
    VECTORS = ROOT / "tests/rule-vectors"

    @classmethod
    def setUpClass(cls):
        from tools import check_rules
        cls.tool = check_rules

    @staticmethod
    def document(*rules):
        return ('{"format":"ats-rules-v1","revision":1,"rules":[' + ",".join(rules) + "]}").encode()

    @staticmethod
    def rule(rule_id, match='{"permission":"android.permission.READ_SMS"}', kind="permission"):
        return ('{"id":"%s","version":1,"kind":"%s","category":"pua","explanation":"An example rule.",'
                '"source":"project-rules","group":"project-rules","match":%s}' % (rule_id, kind, match))

    def vectors(self, folder):
        """A folder's vectors: .json, or .bin for bytes that SourceHygieneTests allows in no text file."""
        return sorted(p for p in (self.VECTORS / folder).iterdir() if p.suffix in (".json", ".bin"))

    def refusal(self, data):
        with self.assertRaises(self.tool.RuleError) as caught:
            self.tool.read(data)
        return str(caught.exception)

    def test_the_shipped_rule_set_is_valid_and_empty(self):
        shipped = self.tool.read((ROOT / "rules/rules.json").read_bytes())
        self.assertEqual(shipped["rules"], [])
        self.assertGreaterEqual(shipped["revision"], 1)

    def test_valid_vectors_read_as_the_engine_reads_them(self):
        paths = self.vectors("valid")
        self.assertGreaterEqual(len(paths), 4)
        for path in paths:
            with self.subTest(path.name):
                expected = path.with_suffix(".txt").read_text(encoding="ascii").splitlines()
                self.assertEqual(self.tool.summaries(self.tool.read(path.read_bytes())), expected)

    def test_invalid_vectors_are_refused_for_the_engines_reasons(self):
        paths = self.vectors("invalid")
        self.assertGreaterEqual(len(paths), 100)
        for path in paths:
            with self.subTest(path.name):
                expected = path.with_suffix(".txt").read_text(encoding="ascii").splitlines()
                self.assertEqual([self.refusal(path.read_bytes())], expected)

    def test_only_bytes_a_text_file_cannot_hold_are_binary(self):
        binary = sorted(self.VECTORS.rglob("*.bin"))
        self.assertGreaterEqual(len(binary), 8)
        for path in binary:
            with self.subTest(path.name):
                data = path.read_bytes()
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                self.assertTrue(any(SourceHygieneTests.hidden(c) for c in text if c != "\n"),
                                "a .bin vector that is clean text belongs in a .json file, where the check reads it")
        attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
        self.assertIn("*.bin binary", attributes, "git must not normalize line endings in a byte-level vector")

    def test_bounds(self):
        empty = self.document()
        self.assertEqual(self.tool.read(empty + b" " * (self.tool.MAX_BYTES - len(empty)))["rules"], [])
        self.assertEqual(self.refusal(empty + b" " * (self.tool.MAX_BYTES - len(empty) + 1)),
                         "A rule set is at most 1048576 bytes")
        self.assertEqual(self.refusal(b"[" * 1_000_000), "Not a valid rule set: nesting deeper than 6 at character 6")
        rules = [self.rule(f"rule-{i}") for i in range(self.tool.MAX_RULES)]
        self.assertEqual(len(self.tool.read(self.document(*rules))["rules"]), 2000)
        self.assertIn("an array with more than 2000 items",
                      self.refusal(self.document(*rules, self.rule("rule-2000"))))
        self.assertIn("a number above 9223372036854775807",
                      self.refusal(b'{"format":"ats-rules-v1","revision":' + b"9" * 5000 + b',"rules":[]}'))

    def test_errors_name_the_path_not_the_value(self):
        bad = self.rule("second", '{"sha256":"zzzz-not-a-digest"}', kind="exact-hash")
        message = self.refusal(self.document(self.rule("first"), bad))
        self.assertEqual(message, "rules[1].match.sha256: not a lowercase SHA-256 digest")

    def test_the_command_reports_each_file(self):
        tool = [sys.executable, str(ROOT / "tools/check_rules.py")]
        ok = subprocess.run(tool + [str(ROOT / "rules/rules.json")], capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("rules.json: ats-rules-v1 revision 1, 0 rules", ok.stdout)
        unknown_kind = self.VECTORS / "invalid/unknown-kind.json"
        with tempfile.TemporaryDirectory() as folder:
            large = Path(folder) / "large.json"
            large.write_bytes(self.document() + b" " * self.tool.MAX_BYTES)
            mixed = subprocess.run(tool + [str(unknown_kind), str(large), str(ROOT / "rules/rules.json")],
                                   capture_output=True, text=True)
        self.assertEqual(mixed.returncode, 1, "any refused file fails the command, wherever it is listed")
        self.assertEqual(mixed.stdout.splitlines(), [
            f"{unknown_kind}: rules[0].kind: not a kind this format has",
            f"{large}: A rule set is at most 1048576 bytes",
            f"{ROOT / 'rules/rules.json'}: ats-rules-v1 revision 1, 0 rules"])

    def test_ci_checks_the_rule_set(self):
        workflow = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        self.assertIn("python3 tools/check_rules.py rules/rules.json", workflow)


class SourceHygieneTests(unittest.TestCase):
    """No text file holds a character that hides or reorders text: bidirectional controls ("Trojan Source",
    CVE-2021-42574), zero-width and tag characters, private-use or unassigned code points, and controls other than tab.
    What a reviewer reads is then what compiles, and what a model reads. A test that needs one writes an escape."""
    TEXT = {".java", ".kt", ".kts", ".py", ".md", ".json", ".xml", ".txt", ".yml", ".yaml", ".toml", ".properties",
            ".pro", ".cfg", ".csv", ".sh"}
    SKIP = {".git", ".gradle", ".kotlin", ".idea", "build", "__pycache__"}
    HIDDEN = {"Cf", "Co", "Cn", "Cs", "Zl", "Zp"}

    @classmethod
    def hidden(cls, char):
        category = unicodedata.category(char)
        return category in cls.HIDDEN or (category == "Cc" and char != "\t")

    def test_the_check_flags_what_hides_text(self):
        flagged = (0x202E, 0x202A, 0x2066, 0x2069, 0x200B, 0x200D, 0x200E, 0x061C, 0xFEFF, 0x00AD, 0x2028, 0x2029,
                   0xE0001, 0xE0041, 0x1B, 0x7F, 0x0D, 0xF8FF, 0x0378)
        self.assertEqual([f"U+{code:04X}" for code in flagged if not self.hidden(chr(code))], [])
        shown = (0x61, 0xC9, 0x2014, 0x20, 0x09, 0x1F916)
        self.assertEqual([f"U+{code:04X}" for code in shown if self.hidden(chr(code))], [])
        explicit = {"LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"}
        missed = [f"U+{code:04X}" for code in range(0x110000)
                  if unicodedata.bidirectional(chr(code)) in explicit and not self.hidden(chr(code))]
        self.assertEqual(missed, [], "every explicit bidirectional control is flagged")

    def test_no_text_file_hides_text(self):
        found = []
        for folder, dirs, files in os.walk(ROOT):
            dirs[:] = sorted(d for d in dirs if d not in self.SKIP)
            for name in sorted(files):
                path = Path(folder) / name
                if path.suffix not in self.TEXT or path.is_symlink():
                    continue
                # Split at line feeds only: splitlines() would also split at U+2028, U+2029 and CR, hiding them.
                for number, line in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
                    codes = sorted({f"U+{ord(c):04X}" for c in line if self.hidden(c)})
                    if codes:
                        found.append(f"{path.relative_to(ROOT)}:{number}: {', '.join(codes)}")
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
