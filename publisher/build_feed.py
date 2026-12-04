"""Build a review candidate from Échap hash metadata. Python 3.10+, standard library."""
import argparse
import csv
import hashlib
import io
import json
import re
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
REPO = "AssoEchap/stalkerware-indicators"
BASE = "https://github.com/" + REPO
API = "https://api.github.com/repos/" + REPO + "/commits?per_page=1&sha="
RAW = "https://raw.githubusercontent.com/" + REPO
COLUMNS = ["SHA256", "Package Name", "Certificate", "Version", "App"]
MAX_BYTES = 16 * 1024 * 1024
MAX_ROWS = 200_000
DIGEST = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
FILES = ("echap.sha256", "indicators.sqlite", "provenance.json")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class FixedHostOnly(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Unexpected redirect from a fixed upstream endpoint")


def download(url, cap):
    request = Request(url, headers={"User-Agent": "android-threat-scanner-feed/0.1"})
    with build_opener(FixedHostOnly()).open(request, timeout=25) as reply:
        body = reply.read(cap + 1)
    if len(body) > cap:
        raise ValueError("Upstream response exceeds the input budget")
    return body


def normalize(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("CSV exceeds input budget")
    rows = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    if next(rows, None) != COLUMNS:
        raise ValueError("Upstream CSV schema changed")
    hashes = set()
    count = 0
    for count, row in enumerate(rows, 1):
        if count > MAX_ROWS or len(row) != len(COLUMNS):
            raise ValueError(f"Unexpected source row at line {count + 1}")
        digest = row[0].lower()
        if DIGEST.fullmatch(digest) is None:
            raise ValueError(f"Invalid file SHA-256 at line {count + 1}")
        hashes.add(digest)
    if not hashes:
        raise ValueError("Empty source")
    return sorted(hashes), count


def make_db(path, hashes, revision):
    with sqlite3.connect(path) as db:
        db.executescript((ROOT / "publisher/schema.sql").read_text(encoding="utf-8"))
        db.execute("INSERT INTO source VALUES (?, ?, ?, ?)", ("echap", revision, "CC-BY-4.0", BASE))
        db.executemany("INSERT INTO artifact_hash VALUES (?, 'echap', 'listed')", ((h,) for h in hashes))
        if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("Candidate database failed integrity check")
    db.close()


def build(raw, revision, source_date, out):
    if REVISION.fullmatch(revision) is None:
        raise ValueError("Expected an immutable 40-character source revision")
    datetime.strptime(source_date, "%Y-%m-%dT%H:%M:%SZ")
    hashes, count = normalize(raw)
    logical = ("\n".join(hashes) + "\n").encode("ascii")
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        raise ValueError("Use a new output directory for each candidate")
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp) / "candidate"
        stage.mkdir()
        (stage / FILES[0]).write_bytes(logical)
        db_path = stage / FILES[1]
        make_db(db_path, hashes, revision)
        meta = {
            "schema": 1, "source": "echap", "license": "CC-BY-4.0",
            "attribution": "Julien Voisin and Tek for Échap, and repository contributors",
            "upstream": BASE + "/blob/" + revision + "/samples.csv",
            "revision": revision, "source_commit_utc": source_date,
            "raw_sha256": sha256(raw), "canonical_sha256": sha256(logical),
            "sqlite_sha256": sha256(db_path.read_bytes()),
            "rows_seen": count, "unique_hashes": len(hashes), "assessment": "listed",
            "transformation": "Retained only the whole-file SHA256 column. Lowercased, deduplicated and sorted."
        }
        (stage / FILES[2]).write_text(json.dumps(meta, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                     encoding="utf-8")
        stage.rename(out)
    return meta


def compare(candidate, previous):
    old = set((previous / FILES[0]).read_text(encoding="ascii").splitlines())
    new = set((candidate / FILES[0]).read_text(encoding="ascii").splitlines())
    return {"added": len(new - old), "removed": len(old - new), "baseline": len(old)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--latest", action="store_true", help="Resolve the fixed upstream master branch to a commit")
    source.add_argument("--revision", help="Fetch an immutable upstream commit or identify local input")
    parser.add_argument("--csv", type=Path, help="Use local CSV bytes with --revision and --source-date")
    parser.add_argument("--source-date", help="UTC source commit time for local replay, e.g. 2026-10-20T19:19:33Z")
    parser.add_argument("--out", required=True, type=Path, help="New candidate directory")
    args = parser.parse_args()
    if args.revision and not REVISION.fullmatch(args.revision):
        parser.error("--revision must be a lowercase full Git SHA")
    if args.csv:
        if not args.revision or not args.source_date:
            parser.error("--csv needs --revision and --source-date")
        with args.csv.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        revision, stamp = args.revision, args.source_date
    else:
        if args.source_date:
            parser.error("--source-date applies only to a local CSV")
        ref = args.revision or "master"
        # The list endpoint omits potentially large per-file commit diffs.
        entries = json.loads(download(API + ref, 512 * 1024))
        if not isinstance(entries, list) or len(entries) != 1:
            raise ValueError("Upstream commit lookup failed")
        entry = entries[0]
        revision, stamp = entry["sha"], entry["commit"]["committer"]["date"]
        if not REVISION.fullmatch(revision) or (args.revision and args.revision != revision):
            raise ValueError("Commit resolution mismatch")
        raw = download(RAW + "/" + revision + "/samples.csv", MAX_BYTES)
    result = build(raw, revision, stamp, args.out)
    summary = {"source_revision": revision, "unique_hashes": result["unique_hashes"],
               "checked_at_utc": datetime.now(timezone.utc).isoformat(), "state": "review_candidate"}
    if (ROOT / "seed" / FILES[0]).is_file():
        summary["vs_bundled_seed"] = compare(args.out, ROOT / "seed")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
