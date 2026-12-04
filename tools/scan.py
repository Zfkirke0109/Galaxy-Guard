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


def stream_hash(stream, limit=LIMIT):
    if limit < 0:
        raise ValueError("Negative byte limit")
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = stream.read(min(65536, limit - total + 1))
        if not chunk:
            return digest.hexdigest()
        total += len(chunk)
        if total > limit:
            raise ValueError("File exceeds the size limit")
        digest.update(chunk)


def look_up(digest, seed=SEED):
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Expected 64 lowercase hexadecimal characters")
    meta = json.loads((seed / "provenance.json").read_text(encoding="utf-8"))
    data = seed / "indicators.sqlite"
    if hashlib.sha256(data.read_bytes()).hexdigest() != meta["sqlite_sha256"]:
        raise ValueError("Bundled database checksum mismatch")
    with closing(sqlite3.connect(data.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        hit = db.execute("SELECT 1 FROM artifact_hash WHERE sha256=? AND source_id='echap' AND assessment='listed'",
                         (digest,)).fetchone() is not None
    if digest == MARKER:
        verdict = "TEST_MARKER"
        evidence = "project-self-test"
    elif hit:
        verdict = "SOURCE_LISTED"
        evidence = "echap"
    else:
        verdict = "NO_KNOWN_MATCH"
        evidence = None
    return {"outcome": verdict, "sha256": digest, "evidence_source": evidence,
            "database_source": "echap", "revision": meta["revision"], "source_commit_utc": meta["source_commit_utc"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    arg = parser.add_mutually_exclusive_group(required=True)
    arg.add_argument("file", type=Path, nargs="?")
    arg.add_argument("--lookup", metavar="SHA256", help="Look up metadata without scanning a file")
    args = parser.parse_args()
    try:
        if args.file:
            with args.file.open("rb") as stream:
                digest = stream_hash(stream)
            result = {"coverage": "whole_file_hash", **look_up(digest)}
        else:
            result = {"coverage": "digest_lookup_only", **look_up(args.lookup)}
    except (ValueError, OSError, sqlite3.Error, KeyError) as error:
        print(json.dumps({"coverage": "incomplete", "reason": str(error)}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
