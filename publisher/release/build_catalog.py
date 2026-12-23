"""Builds one feed generation (issue 06): catalog.json and the record targets it names.

Each input is a promoted candidate from publisher/build_feed.py: a canonical list `<source>.sha256` and its
`provenance.json`. The catalog tells the app what the generation holds: schema, generation, minimum reader,
data date, and for each source its revision, date, input digest, record count, list digest, target name,
license, attribution, upstream link, transformation notice, scope and independence group, plus the reviewer
withdrawals the candidates applied. Record targets are copied unchanged. Standard library only; signing is
publisher/release/sign_feed.py.

    python3 publisher/release/build_catalog.py --generation N --candidate DIR [--candidate DIR ...] --out NEW_DIR

The bundled seed is generation 1: `--generation 1 --candidate seed` reproduces seed/catalog.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from publisher import build_feed  # noqa: E402

CATALOG = "catalog.json"
SCHEMA = 1
MIN_READER = 1
MAX_SOURCES = 16
MAX_RECORDS = 200_000
RECORD = 65
# A reader-1 app downloads a generation's record files into memory: at most this many bytes together, and this many of catalog.json.
MAX_GENERATION_BYTES = 32 * 1024 * 1024
MAX_CATALOG_BYTES = 4 * 1024 * 1024
HEX64 = re.compile(r"[0-9a-f]{64}")
RECORD_HEX = re.compile(rb"[0-9a-f]{64}\n")
SOURCE_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
REVISION = re.compile(r"[!-~]{1,128}")
LICENSE = re.compile(r"[A-Za-z0-9.+-]{1,64}")
HTTPS = re.compile(r"https://[!-~]{1,504}")
# The app's own rule: 1-512 characters, and no \p{Cntrl}. That is C0 and DEL on a JVM, and also C1 on Android.
TEXT = re.compile(r"[^\x00-\x1f\x7f-\x9f]{1,512}")
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
STAMP = "%Y-%m-%dT%H:%M:%SZ"
WITHDRAWAL_FIELDS = ("source", "sha256", "reason", "reviewer", "time")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _match(pattern, value, what):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"Invalid {what}: {value!r}")
    return value


def _text(value, what):
    if not isinstance(value, str) or not TEXT.fullmatch(value) or not value.strip():
        raise ValueError(f"{what} must be 1 to 512 printable characters")
    return value


def utc(value, what):
    """A UTC time in the one form the app accepts, such as 2026-12-01T00:00:00Z."""
    _match(UTC, value, what)
    datetime.strptime(value, STAMP)
    return value


def count_records(listing: bytes, source: str) -> int:
    """The number of records in a canonical list: 64 lowercase hex digits and LF each, strictly increasing."""
    if len(listing) % RECORD:
        raise ValueError(f"The {source} list is not a whole number of records")
    previous = b""
    for offset in range(0, len(listing), RECORD):
        record = listing[offset:offset + RECORD]
        if not RECORD_HEX.fullmatch(record) or record <= previous:
            raise ValueError(f"The {source} list is not canonical at record {offset // RECORD + 1}")
        previous = record
    return len(listing) // RECORD


def source_entry(source, listing, *, revision, source_date, input_sha256, license, attribution, upstream,
                 transformation, scope, independence_group) -> dict:
    """One source's catalog entry, checked against its canonical list."""
    _match(SOURCE_ID, source, "source id")
    count = count_records(listing, source)
    if count == 0:
        raise ValueError(f"Candidate {source} has no records")
    if count > MAX_RECORDS:
        raise ValueError(f"Candidate {source} has {count} records; reader {MIN_READER} allows {MAX_RECORDS}")
    return {
        "id": source,
        "revision": _match(REVISION, revision, f"{source} revision"),
        "source_date": utc(source_date, f"{source} source date"),
        "input_sha256": _match(HEX64, input_sha256, f"{source} input digest"),
        "count": count,
        "canonical_sha256": sha256(listing),
        "target": f"{source}.sha256",
        "license": _match(LICENSE, license, f"{source} license"),
        "attribution": _text(attribution, f"{source} attribution"),
        "upstream": _match(HTTPS, upstream, f"{source} upstream link"),
        "transformation": _text(transformation, f"{source} transformation notice"),
        "scope": _text(scope, f"{source} scope"),
        "independence_group": _match(SOURCE_ID, independence_group, f"{source} independence group"),
    }


def check_withdrawals(withdrawals, source, listing) -> list[dict]:
    """Withdrawals one source applied. None may name a digest the source still lists."""
    if not isinstance(withdrawals, list):
        raise ValueError(f"{source} withdrawals must be a list")
    listed = set(listing.decode("ascii").splitlines())
    for item in withdrawals:
        if not isinstance(item, dict) or set(item) != set(WITHDRAWAL_FIELDS):
            raise ValueError(f"{source} withdrawal fields do not match schema 1")
        if item["source"] != source:
            raise ValueError(f"A {source} candidate carries a withdrawal for {item['source']!r}")
        if _match(HEX64, item["sha256"], "withdrawn digest") in listed:
            raise ValueError(f"{source} still lists withdrawn digest {item['sha256']}")
        _text(item["reason"], "withdrawal reason")
        _text(item["reviewer"], "withdrawal reviewer")
        utc(item["time"], "withdrawal time")
    return list(withdrawals)


def describe(candidate: Path, registry: dict) -> tuple[dict, bytes, list[dict]]:
    """A promoted candidate's catalog entry, record list and applied withdrawals."""
    candidate = Path(candidate)
    meta = json.loads((candidate / "provenance.json").read_text(encoding="utf-8"))
    if not isinstance(meta, dict) or meta.get("schema") != 1:
        raise ValueError(f"{candidate}: unsupported provenance")
    source = _match(SOURCE_ID, meta.get("source"), "source id")
    entry = build_feed.require_source(registry, source)
    for field in ("license", "attribution"):
        if meta.get(field) != entry[field]:
            raise ValueError(f"The {source} provenance {field} does not match the source registry")
    listing = (candidate / f"{source}.sha256").read_bytes()
    description = source_entry(
        source, listing, revision=meta.get("revision"), source_date=meta.get("source_commit_utc"),
        input_sha256=meta.get("raw_sha256"), license=entry["license"], attribution=entry["attribution"],
        upstream=meta.get("upstream"), transformation=meta.get("transformation"), scope=entry["scope"],
        independence_group=entry["independence_group"])
    if meta.get("unique_hashes") != description["count"]:
        raise ValueError(f"The {source} provenance counts {meta.get('unique_hashes')!r} records, the list "
                         f"{description['count']}")
    if meta.get("canonical_sha256") != description["canonical_sha256"]:
        raise ValueError(f"The {source} list does not match its provenance digest")
    return description, listing, check_withdrawals(meta.get("withdrawals", []), source, listing)


def catalog(generation, sources, withdrawals=(), data_as_of=None) -> bytes:
    """catalog.json for one generation. data_as_of defaults to the newest source date."""
    if type(generation) is not int or generation < 1:
        raise ValueError(f"The generation must be a positive integer, not {generation!r}")
    if not 1 <= len(sources) <= MAX_SOURCES:
        raise ValueError(f"A generation has 1 to {MAX_SOURCES} sources, not {len(sources)}")
    ids = [s["id"] for s in sources]
    if len(set(ids)) != len(ids):
        raise ValueError("A source appears more than once")
    keys = [(w["source"], w["sha256"]) for w in withdrawals]
    if len(set(keys)) != len(keys):
        raise ValueError("A withdrawal appears more than once")
    size = sum(s["count"] for s in sources) * RECORD
    if size > MAX_GENERATION_BYTES:
        raise ValueError(f"The record files total {size} bytes; reader {MIN_READER} downloads {MAX_GENERATION_BYTES}")
    newest = max(s["source_date"] for s in sources)
    data_as_of = newest if data_as_of is None else utc(data_as_of, "data_as_of")
    if data_as_of < newest:
        raise ValueError(f"data_as_of {data_as_of} is older than source date {newest}")
    body = {
        "schema": SCHEMA, "generation": generation, "min_reader": MIN_READER, "data_as_of": data_as_of,
        "sources": sorted(sources, key=lambda s: s["id"]),
        "withdrawals": sorted(withdrawals, key=lambda w: (w["source"], w["sha256"])),
    }
    data = (json.dumps(body, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(data) > MAX_CATALOG_BYTES:
        raise ValueError(f"{CATALOG} has {len(data)} bytes; reader {MIN_READER} downloads {MAX_CATALOG_BYTES}")
    return data


def build(candidates, generation, registry=None, data_as_of=None) -> dict[str, bytes]:
    """{target name: bytes} for catalog.json and each source's record list."""
    registry = build_feed.load_sources() if registry is None else registry
    sources, files, withdrawals = [], {}, []
    for candidate in candidates:
        description, listing, applied = describe(candidate, registry)
        if description["target"] in files:
            raise ValueError(f"Source {description['id']} appears more than once")
        sources.append(description)
        files[description["target"]] = listing
        withdrawals += applied
    files[CATALOG] = catalog(generation, sources, withdrawals, data_as_of)
    return files


def write(files: dict[str, bytes], out: Path) -> None:
    """Stages the bundle beside out and renames it into place only when complete."""
    out = Path(out)
    if out.exists():
        raise ValueError(f"{out} exists; choose a new directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp) / "bundle"
        stage.mkdir()
        for name, data in files.items():
            (stage / _match(re.compile(r"[a-z0-9][a-z0-9._-]{0,127}"), name, "target name")).write_bytes(data)
        stage.rename(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--generation", type=int, required=True)
    parser.add_argument("--candidate", type=Path, action="append", required=True,
                        help="a promoted candidate directory; repeat for each source")
    parser.add_argument("--data-as-of", help="UTC time the data was confirmed current; default: newest source date")
    parser.add_argument("--out", type=Path, required=True, help="a new directory for the bundle")
    args = parser.parse_args(argv)
    try:
        files = build(args.candidate, args.generation, data_as_of=args.data_as_of)
        write(files, args.out)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"generation {args.generation}: {CATALOG} {sha256(files[CATALOG])} in {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
