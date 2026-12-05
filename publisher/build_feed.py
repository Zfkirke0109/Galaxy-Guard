"""Build a review candidate from Échap hash metadata. Python 3.10+, standard library."""
import argparse
import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import tempfile
import time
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
MAX_SECONDS = 60
DIGEST = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
SOURCE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
STAMP = "%Y-%m-%dT%H:%M:%SZ"
FILES = ("echap.sha256", "indicators.sqlite", "provenance.json")
SOURCES = ROOT / "publisher/sources.json"
WITHDRAWALS = ROOT / "publisher/withdrawals.json"
PROMOTED = ROOT / "seed"
# Fetch endpoints belong to the parser, not to the registry, so a registry edit cannot redirect a download.
PARSERS = {"echap-samples-csv-v1"}
BUDGET_CAPS = {"bytes": MAX_BYTES, "rows": MAX_ROWS, "seconds": MAX_SECONDS}
# Proposed initial review gates (docs/Daily_Updates.md).
MAX_REMOVED_PERCENT = 5
MAX_CHANGE_PERCENT = 25
SOURCE_FIELDS = {
    "id": str, "enabled": bool, "name": str, "license": str, "terms_url": str, "terms_review": dict,
    "scope": str, "auth": str, "redistribution": str, "attribution": str, "budgets": dict,
    "parser": (str, type(None)), "independence_group": str, "revocation_channel": str,
}
WITHDRAWAL_FIELDS = ("source", "sha256", "reason", "reviewer", "time")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def utc_now():
    return datetime.now(timezone.utc).strftime(STAMP)


class FixedHostOnly(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Unexpected redirect from a fixed upstream endpoint")


def download(url, cap, timeout):
    """Reads at most cap bytes, refusing redirects. timeout bounds the whole transfer, not just each read."""
    deadline = time.monotonic() + timeout
    request = Request(url, headers={"User-Agent": "android-threat-scanner-feed/0.1"})
    body = bytearray()
    with build_opener(FixedHostOnly()).open(request, timeout=timeout) as reply:
        while len(body) <= cap:
            chunk = reply.read(min(64 * 1024, cap + 1 - len(body)))
            if time.monotonic() > deadline:
                raise ValueError("Upstream transfer exceeded the time budget")
            if not chunk:
                break
            body += chunk
    if len(body) > cap:
        raise ValueError("Upstream response exceeds the input budget")
    return bytes(body)


def load_sources(path=SOURCES):
    """Loads the maintainer's source registry (schema 1). Anything unexpected is an error, never a default."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or set(data) != {"schema", "sources"} or data["schema"] != 1
            or not isinstance(data["sources"], list)):
        raise ValueError("Unsupported source registry")
    registry = {}
    for entry in data["sources"]:
        if not isinstance(entry, dict) or set(entry) != set(SOURCE_FIELDS):
            raise ValueError("Source entry fields do not match registry schema 1")
        for key, kind in SOURCE_FIELDS.items():
            if not isinstance(entry[key], kind):
                raise ValueError(f"Source field {key!r} has the wrong type")
        source = entry["id"]
        if not SOURCE_ID.fullmatch(source) or source in registry:
            raise ValueError(f"Invalid or duplicate source id {source!r}")
        budgets = entry["budgets"]
        if set(budgets) != set(BUDGET_CAPS) or any(
                type(budgets[key]) is not int or not 0 < budgets[key] <= cap for key, cap in BUDGET_CAPS.items()):
            raise ValueError(f"Source {source!r} budgets must be positive integers within the hard caps")
        review = entry["terms_review"]
        if (set(review) != {"date", "basis"} or not all(isinstance(v, str) for v in review.values())
                or not review["basis"].strip()):
            raise ValueError(f"Source {source!r} needs a terms review date and basis")
        datetime.strptime(review["date"], "%Y-%m-%d")
        if entry["enabled"] and entry["parser"] not in PARSERS:
            raise ValueError(f"Enabled source {source!r} has no supported parser")
        registry[source] = entry
    return registry


def require_source(registry, source_id):
    entry = registry.get(source_id)
    if entry is None:
        raise ValueError(f"Unknown source {source_id!r}")
    if not entry["enabled"]:
        raise ValueError(f"Source {source_id!r} is not approved for ingestion")
    return entry


def load_withdrawals(path=WITHDRAWALS):
    """Reviewer-approved withdrawals (schema 1). Each removes one digest from one source only."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or set(data) != {"schema", "withdrawals"} or data["schema"] != 1
            or not isinstance(data["withdrawals"], list)):
        raise ValueError("Unsupported withdrawals file")
    seen = set()
    for item in data["withdrawals"]:
        if (not isinstance(item, dict) or set(item) != set(WITHDRAWAL_FIELDS)
                or not all(isinstance(item[key], str) for key in WITHDRAWAL_FIELDS)):
            raise ValueError("Withdrawal fields do not match schema 1")
        if not SOURCE_ID.fullmatch(item["source"]) or not DIGEST.fullmatch(item["sha256"]):
            raise ValueError("Withdrawal names an invalid source or digest")
        if not item["reason"].strip() or not item["reviewer"].strip():
            raise ValueError("A withdrawal needs a reason and a reviewer")
        datetime.strptime(item["time"], STAMP)
        key = (item["source"], item["sha256"])
        if key in seen:
            raise ValueError("Duplicate withdrawal")
        seen.add(key)
    return data["withdrawals"]


def normalize(raw, max_bytes=MAX_BYTES, max_rows=MAX_ROWS):
    if len(raw) > max_bytes:
        raise ValueError("CSV exceeds input budget")
    rows = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    if next(rows, None) != COLUMNS:
        raise ValueError("Upstream CSV schema changed")
    hashes = set()
    count = 0
    for count, row in enumerate(rows, 1):
        if count > max_rows or len(row) != len(COLUMNS):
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


def promoted_identity(promoted):
    """Revision and commit time of the last promoted set, or (None, None) before the first promotion."""
    meta_path = Path(promoted) / FILES[2]
    if not meta_path.is_file():
        return None, None
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    return meta["revision"], meta["source_commit_utc"]


def review(hashes, withdrawn, revision, canonical, promoted):
    """Diff against the last promoted set, and the review gates. Approved withdrawals never count as removals."""
    baseline, old = None, []
    meta_path = Path(promoted) / FILES[2]
    if meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        listing = (Path(promoted) / FILES[0]).read_bytes()
        if meta.get("source") != "echap" or sha256(listing) != meta["canonical_sha256"]:
            raise ValueError("Promoted baseline does not match its provenance")
        old = listing.decode("ascii").splitlines()
        baseline = {"revision": meta["revision"], "canonical_sha256": meta["canonical_sha256"], "count": len(old)}
    new, previous = set(hashes), set(old)
    removed = sorted(previous - new)
    upstream_removed = [h for h in removed if h not in withdrawn]
    reasons = []
    if baseline is None:
        reasons.append("new_source")
    else:
        if len(upstream_removed) * 100 > len(old) * MAX_REMOVED_PERCENT:
            reasons.append("removals_over_5_percent")
        if abs(len(hashes) - len(old)) * 100 > len(old) * MAX_CHANGE_PERCENT:
            reasons.append("count_change_over_25_percent")
    return {"schema": 1, "source": "echap", "baseline": baseline,
            "candidate": {"revision": revision, "canonical_sha256": canonical, "count": len(hashes)},
            "added": sorted(new - previous), "removed": removed, "withdrawn": sorted(withdrawn),
            "review_required": bool(reasons), "reasons": reasons}


def build_candidate(raw, revision, source_date, out, promoted=None, withdrawals=(), budgets=None):
    """Stages a candidate and renames it into place only when complete. Returns (provenance, diff or None)."""
    if REVISION.fullmatch(revision) is None:
        raise ValueError("Expected an immutable 40-character source revision")
    datetime.strptime(source_date, STAMP)
    budgets = budgets or BUDGET_CAPS
    hashes, count = normalize(raw, budgets["bytes"], budgets["rows"])
    listed = set(hashes)
    applied = sorted((w for w in withdrawals if w["source"] == "echap" and w["sha256"] in listed),
                     key=lambda w: w["sha256"])
    withdrawn = {w["sha256"] for w in applied}
    hashes = [h for h in hashes if h not in withdrawn]
    if not hashes:
        raise ValueError("No records remain after withdrawals")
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
            "transformation": "Retained only the whole-file SHA256 column. Lowercased, deduplicated and sorted.",
            "withdrawals": applied,
        }
        (stage / FILES[2]).write_text(json.dumps(meta, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                      encoding="utf-8")
        diff = None
        if promoted is not None:
            diff = review(hashes, withdrawn, revision, meta["canonical_sha256"], promoted)
            (stage / "diff.json").write_text(json.dumps(diff, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        stage.rename(out)
    return meta, diff


def build(raw, revision, source_date, out, promoted=None, withdrawals=(), budgets=None):
    return build_candidate(raw, revision, source_date, out, promoted, withdrawals, budgets)[0]


def compare(candidate, previous):
    old = set((previous / FILES[0]).read_text(encoding="ascii").splitlines())
    new = set((candidate / FILES[0]).read_text(encoding="ascii").splitlines())
    return {"added": len(new - old), "removed": len(old - new), "baseline": len(old)}


def write_atomic(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        handle.write(text)
    os.replace(handle.name, path)


def finish(record, poll_path, code):
    text = json.dumps(record, sort_keys=True)
    if poll_path:
        write_atomic(poll_path, text + "\n")
    print(text)
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--latest", action="store_true", help="Resolve the fixed upstream master branch to a commit")
    source.add_argument("--revision", help="Fetch an immutable upstream commit or identify local input")
    parser.add_argument("--csv", type=Path, help="Use local CSV bytes with --revision and --source-date")
    parser.add_argument("--source-date", help="UTC source commit time for local replay, e.g. 2026-10-20T19:19:33Z")
    parser.add_argument("--out", required=True, type=Path, help="New candidate directory")
    parser.add_argument("--source", default="echap", help="Registry id of the source to poll")
    parser.add_argument("--sources", type=Path, default=SOURCES, help="Source registry")
    parser.add_argument("--promoted", type=Path, default=PROMOTED, help="Last promoted set for the diff and gates")
    parser.add_argument("--withdrawals", type=Path, default=WITHDRAWALS, help="Reviewer-approved withdrawals")
    parser.add_argument("--poll", type=Path, help="Also write the poll record to this file")
    args = parser.parse_args()
    if args.revision and not REVISION.fullmatch(args.revision):
        parser.error("--revision must be a lowercase full Git SHA")
    if args.csv and (not args.revision or not args.source_date):
        parser.error("--csv needs --revision and --source-date")
    if args.source_date and not args.csv:
        parser.error("--source-date applies only to a local CSV")
    # Configuration is checked before any network access.
    try:
        entry = require_source(load_sources(args.sources), args.source)
        withdrawals = load_withdrawals(args.withdrawals)
        last_revision, last_date = promoted_identity(args.promoted)
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    budgets = entry["budgets"]
    record = {"schema": 1, "source": entry["id"], "checked_at_utc": utc_now(), "candidate": None, "gates": None}
    try:
        if args.csv:
            with args.csv.open("rb") as stream:
                raw = stream.read(budgets["bytes"] + 1)
            revision, stamp = args.revision, args.source_date
        else:
            # The list endpoint omits potentially large per-file commit diffs.
            entries = json.loads(download(API + (args.revision or "master"), 512 * 1024, budgets["seconds"]))
            if not isinstance(entries, list) or len(entries) != 1:
                raise ValueError("Upstream commit lookup failed")
            revision, stamp = entries[0]["sha"], entries[0]["commit"]["committer"]["date"]
            if not REVISION.fullmatch(revision) or (args.revision and args.revision != revision):
                raise ValueError("Commit resolution mismatch")
            if args.latest and revision == last_revision:
                # Nothing new upstream: keep the promoted revision and its date; build nothing.
                record.update(state="unchanged", source_revision=last_revision, source_commit_utc=last_date)
                return finish(record, args.poll, 0)
            raw = download(RAW + "/" + revision + "/samples.csv", budgets["bytes"], budgets["seconds"])
        meta, diff = build_candidate(raw, revision, stamp, args.out, args.promoted, withdrawals, budgets)
    except (OSError, ValueError, KeyError, TypeError, csv.Error, sqlite3.Error) as error:
        # A failed poll keeps the last good revision and leaves no candidate.
        record.update(state="failed", source_revision=last_revision, source_commit_utc=last_date, error=str(error))
        return finish(record, args.poll, 1)
    record.update(state="unchanged" if revision == last_revision else "changed", source_revision=revision,
                  source_commit_utc=stamp, candidate=str(args.out), unique_hashes=meta["unique_hashes"],
                  gates={"review_required": diff["review_required"], "reasons": diff["reasons"]})
    return finish(record, args.poll, 0)


if __name__ == "__main__":
    raise SystemExit(main())
