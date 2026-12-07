"""Read-only host reference scanner for the bundled Android seed."""
import argparse
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEED = ROOT / "seed"
LIMIT = 256 * 1024 * 1024
MARKER = "67dab3537b6f269fb8029636396f76ccfb0743f25ab7cde350e1b0d52ebacb07"

# ScanReport v2, as defined by the engine (engine/.../report) and docs/Execution_Plan.md section 5.
REPORT_SCHEMA = 2
VERDICTS = ("SELF_TEST", "REVIEW", "NO_KNOWN_MATCH", "NONE")
# The flags this tool can report: the names of the engine's Decision.Flag that its evidence can raise.
FLAGS = ("DISAGREEMENT",)
COVERAGES = ("COMPLETE", "INCOMPLETE")
REASONS = ("OVERSIZE", "STALLED", "UNAVAILABLE", "ACCESS_DENIED", "READ_ERROR", "DATABASE_UNAVAILABLE")
REPORT_VERDICT = {"TEST_MARKER": "SELF_TEST", "SOURCE_LISTED": "REVIEW", "NO_KNOWN_MATCH": "NO_KNOWN_MATCH"}
SELF_TEST_EVIDENCE = {"source": "project-self-test", "evidence_id": "self-test-v1",
                      "strength": "exact-hash", "category": "test-marker"}
DATABASE_SOURCE = "echap"
# The bundled seed is generation 1. Later generations come from the evidence store (issue 05).
SEED_GENERATION = 1


class SizeLimit(ValueError):
    """The stream holds more bytes than the scan budget."""


class Stalled(OSError):
    """The stream returned no data before end of file."""


class _Progress:
    bytes_read = 0


def _hash(stream, limit, progress):
    if limit < 0:
        raise ValueError("Negative byte limit")
    digest = hashlib.sha256()
    while True:
        chunk = stream.read(min(65536, limit - progress.bytes_read + 1))
        if chunk is None:
            raise Stalled("The stream returned no data before end of file")
        if not chunk:
            return digest.hexdigest()
        progress.bytes_read += len(chunk)
        if progress.bytes_read > limit:
            raise SizeLimit("File exceeds the size limit")
        digest.update(chunk)


def stream_hash(stream, limit=LIMIT):
    return _hash(stream, limit, _Progress())


def _check(digest, seed):
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Expected 64 lowercase hexadecimal characters")
    meta = json.loads((seed / "provenance.json").read_text(encoding="utf-8"))
    data = seed / "indicators.sqlite"
    if hashlib.sha256(data.read_bytes()).hexdigest() != meta["sqlite_sha256"]:
        raise ValueError("Bundled database checksum mismatch")
    with closing(sqlite3.connect(data.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        hit = db.execute("SELECT 1 FROM artifact_hash WHERE sha256=? AND source_id='echap' AND assessment='listed'",
                         (digest,)).fetchone() is not None
    # As the engine's EvidencePolicy decides for this evidence: a listing outweighs the marker, which stays evidence.
    if hit:
        return "SOURCE_LISTED", DATABASE_SOURCE, meta
    if digest == MARKER:
        return "TEST_MARKER", "project-self-test", meta
    return "NO_KNOWN_MATCH", None, meta


def _legacy(digest, outcome, evidence, meta):
    return {"outcome": outcome, "sha256": digest, "evidence_source": evidence,
            "database_source": DATABASE_SOURCE, "revision": meta["revision"],
            "source_commit_utc": meta["source_commit_utc"]}


def look_up(digest, seed=SEED):
    outcome, evidence, meta = _check(digest, seed)
    return _legacy(digest, outcome, evidence, meta)


def _report(verdict, coverage, reason, sha256, bytes_read, database, evidence, flags):
    return {"schema": REPORT_SCHEMA, "verdict": verdict, "coverage": coverage, "reason": reason,
            "sha256": sha256, "bytes_read": bytes_read, "database": database, "evidence": evidence, "flags": flags}


def _stopped(reason, bytes_read, error):
    """An incomplete read: no digest, no verdict, no database claim."""
    return {"coverage": "incomplete", "reason": str(error),
            "report": _report("NONE", "INCOMPLETE", reason, None, bytes_read, None, [], [])}


def scan_file(path, seed=SEED, limit=LIMIT):
    """Hashes one whole file and checks it. Returns the legacy fields plus `report` (ScanReport v2)."""
    progress = _Progress()
    try:
        with Path(path).open("rb") as stream:
            digest = _hash(stream, limit, progress)
    except SizeLimit as error:
        return _stopped("OVERSIZE", progress.bytes_read, error)
    except Stalled as error:
        return _stopped("STALLED", progress.bytes_read, error)
    except FileNotFoundError as error:
        return _stopped("UNAVAILABLE", progress.bytes_read, error)
    except PermissionError as error:
        return _stopped("ACCESS_DENIED", progress.bytes_read, error)
    except OSError as error:
        return _stopped("READ_ERROR", progress.bytes_read, error)
    try:
        outcome, evidence_source, meta = _check(digest, seed)
        database = {"source": DATABASE_SOURCE, "revision": meta["revision"],
                    "source_date": meta["source_commit_utc"], "count": meta["unique_hashes"],
                    "generation": SEED_GENERATION}
    except (ValueError, OSError, sqlite3.Error, KeyError) as error:
        return _stopped("DATABASE_UNAVAILABLE", progress.bytes_read, error)
    evidence = []
    flags = []
    if outcome == "SOURCE_LISTED":
        evidence.append({"source": DATABASE_SOURCE, "evidence_id": digest, "strength": "exact-hash",
                         "category": "surveillance-associated"})
    if digest == MARKER:
        # The marker together with a listing is a disagreement: both sides are evidence, the listing first.
        evidence.append(SELF_TEST_EVIDENCE)
        if outcome == "SOURCE_LISTED":
            flags.append("DISAGREEMENT")
    report = _report(REPORT_VERDICT[outcome], "COMPLETE", None, digest, progress.bytes_read, database, evidence,
                     flags)
    return {"coverage": "whole_file_hash", **_legacy(digest, outcome, evidence_source, meta), "report": report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    arg = parser.add_mutually_exclusive_group(required=True)
    arg.add_argument("file", type=Path, nargs="?")
    arg.add_argument("--lookup", metavar="SHA256", help="Look up metadata without scanning a file")
    args = parser.parse_args()
    if args.file:
        result = scan_file(args.file)
    else:
        # A digest lookup reads no file, so it carries no scan report.
        try:
            result = {"coverage": "digest_lookup_only", **look_up(args.lookup), "report": None}
        except (ValueError, OSError, sqlite3.Error, KeyError) as error:
            result = {"coverage": "incomplete", "reason": str(error), "report": None}
    print(json.dumps(result, sort_keys=True))
    return 2 if result["coverage"] == "incomplete" else 0


if __name__ == "__main__":
    raise SystemExit(main())
