"""Read-only host reference scanner for the bundled Android seed and the project's rule set."""
import argparse
import calendar
import datetime
import hashlib
import importlib.util
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEED = ROOT / "seed"
RULES = ROOT / "rules" / "rules.json"
LIMIT = 256 * 1024 * 1024
MARKER = "67dab3537b6f269fb8029636396f76ccfb0743f25ab7cde350e1b0d52ebacb07"


def _sibling(name):
    """A tool beside this one, loaded from its path, so this works as a script and as part of the tools package."""
    spec = importlib.util.spec_from_file_location(f"_ats_{name}", Path(__file__).with_name(f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The same strict, bounded reader of ats-rules-v1 that holds the engine's RuleSet to tests/rule-vectors.
check_rules = _sibling("check_rules")

# ScanReport v3, as defined by the engine (engine/.../report) and docs/Execution_Plan.md section 5.
REPORT_SCHEMA = 3
VERDICTS = ("SELF_TEST", "REVIEW", "HIGH_CONFIDENCE", "NO_KNOWN_MATCH", "NONE")
# The flags this tool can report: the names of the engine's Decision.Flag that a file's evidence can raise. A file
# has no release, so nothing is known good or set aside, and the host has no withdrawals or exceptions.
FLAGS = ("DISAGREEMENT",)
COVERAGES = ("COMPLETE", "INCOMPLETE")
REASONS = ("OVERSIZE", "STALLED", "UNAVAILABLE", "ACCESS_DENIED", "READ_ERROR", "DATABASE_UNAVAILABLE")
DATABASE_SOURCE = "echap"
# The engine's Kind and Category in declaration order, which is how evidence is sorted, and each kind's specificity.
KINDS = check_rules.KINDS
SPECIFICITY = {"exact-hash": 3, "release": 2, "signer": 1, "package-name": 1, "permission": 1, "manifest": 1}
CATEGORIES = check_rules.CATEGORIES
THREATS = ("surveillance-associated", "pua", "malware")
HARMFUL = check_rules.HARMFUL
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


def read_rules(path=RULES):
    """The rule set at path, read within the format's bounds. Raises ValueError (RuleError) or OSError."""
    with Path(path).open("rb") as handle:
        data = handle.read(check_rules.MAX_BYTES + 1)
    return check_rules.read(data)


def _observation(kind, category, source, evidence_id, group, review=None, explanation=None):
    return {"kind": kind, "category": category, "source": source, "evidence_id": evidence_id, "group": group,
            "review": review, "explanation": explanation}


def _order(o):
    """The engine's EvidencePolicy.ORDER: strongest first, then every field, so that input order never matters.
    A missing review or explanation comes first."""
    review = o["review"]
    return (-SPECIFICITY[o["kind"]], KINDS.index(o["kind"]), CATEGORIES.index(o["category"]), o["source"],
            o["evidence_id"], o["group"],
            () if review is None else (1, review["reviewer"], review["group"], review["date"], review["promotes"]),
            () if o["explanation"] is None else (1, o["explanation"]))


def _start_of_day(date):
    """Milliseconds since the epoch at 00:00 UTC on a yyyy-mm-dd date, as the engine's Fields.startOfDay."""
    return calendar.timegm(datetime.date.fromisoformat(date).timetuple()) * 1000


def _rule_matches_file(rule, digest, now):
    """Only an exact-hash rule can match a file: it has no release, and its permissions and manifest are not read."""
    expires = rule.get("expires")
    if expires is not None and now >= _start_of_day(expires):
        return False
    return rule["kind"] == "exact-hash" and rule["match"]["sha256"] == digest


def _promotes(o):
    """High confidence: an exact file or release labelled harmful, promoted by a reviewer from another group."""
    review = o["review"]
    return (SPECIFICITY[o["kind"]] >= SPECIFICITY["release"] and o["category"] in HARMFUL and review is not None
            and review["promotes"] and review["group"] != o["group"])


def _evidence(o, confirmed):
    return {"source": o["source"], "evidence_id": o["evidence_id"], "strength": o["kind"], "category": o["category"],
            "explanation": o["explanation"], "review": o["review"], "confirmed": confirmed}


def decide(digest, listed, rule_set, now):
    """A file's verdict, evidence and flags, as the engine's EvidencePolicy decides them for a file subject (issues
    10.1 and 10.4): the project's marker, the database's listing and the rules that match, at `now` in milliseconds.
    tests/decision-vectors holds this and the engine to the same reports."""
    observations = []
    if digest == MARKER:
        observations.append(_observation("exact-hash", "test-marker", "project-self-test", "self-test-v1", "project"))
    if listed:
        observations.append(_observation("exact-hash", "surveillance-associated", DATABASE_SOURCE, digest,
                                         DATABASE_SOURCE))
    if rule_set is not None:
        for rule in rule_set["rules"]:
            if _rule_matches_file(rule, digest, now):
                observations.append(_observation(rule["kind"], rule["category"], rule["source"],
                                                 f"{rule['id']}:v{rule['version']}", rule["group"],
                                                 rule.get("review"), rule["explanation"]))
    # The engine keeps one of any observations equal in every field.
    unique = {}
    for o in observations:
        unique.setdefault(_order(o), o)
    ordered = [unique[key] for key in sorted(unique)]
    threats = [o for o in ordered if o["category"] in THREATS]
    markers = [o for o in ordered if o["category"] == "test-marker"]
    specific = [o for o in threats if SPECIFICITY[o["kind"]] >= SPECIFICITY["release"]]
    labels_disagree = (any(o["category"] == "pua" for o in specific)
                       and any(o["category"] in HARMFUL for o in specific))
    disagreement = bool(threats) and (bool(markers) or labels_disagree)
    flags = ["DISAGREEMENT"] if disagreement else []
    if not threats:
        if markers:
            return "SELF_TEST", [_evidence(o, False) for o in markers], flags
        return "NO_KNOWN_MATCH", [], flags
    confirmed = [] if disagreement else [o for o in threats if _promotes(o)]
    evidence = threats + (markers if disagreement else [])
    verdict = "HIGH_CONFIDENCE" if confirmed else "REVIEW"
    return verdict, [_evidence(o, any(o is c for c in confirmed)) for o in evidence], flags


def _report(verdict, coverage, reason, sha256, bytes_read, database, evidence, flags, rules):
    return {"schema": REPORT_SCHEMA, "verdict": verdict, "coverage": coverage, "reason": reason,
            "sha256": sha256, "bytes_read": bytes_read, "database": database, "evidence": evidence, "flags": flags,
            "rules": rules}


def _stopped(reason, bytes_read, error):
    """An incomplete read: no digest, no verdict, no database or rule set claim."""
    return {"coverage": "incomplete", "reason": str(error),
            "report": _report("NONE", "INCOMPLETE", reason, None, bytes_read, None, [], [], None)}


def scan_file(path, seed=SEED, limit=LIMIT, rules=RULES, now=None):
    """Hashes one whole file and checks it against the seed and the rule set at `rules`, at `now` in milliseconds
    since the epoch (the current time by default). Returns the legacy fields, which say what the seed alone says,
    plus `report` (ScanReport v3), the decision. A rule set that cannot be read fails the scan closed."""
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
        rule_set = read_rules(rules)
    except (ValueError, OSError, sqlite3.Error, KeyError) as error:
        return _stopped("DATABASE_UNAVAILABLE", progress.bytes_read, error)
    when = int(time.time() * 1000) if now is None else now
    verdict, evidence, flags = decide(digest, outcome == "SOURCE_LISTED", rule_set, when)
    report = _report(verdict, "COMPLETE", None, digest, progress.bytes_read, database, evidence, flags,
                     rule_set["revision"])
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
