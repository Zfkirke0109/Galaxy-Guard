"""Disposable TUF repositories ("vectors") that hold the app's update client to python-tuf's answers (issue 03).

Each vector is a trusted root plus one or more repository states that a client refreshes in order, keeping its
trusted metadata between steps as it would across app restarts. Every step names the target to fetch and the
expected outcome. The python-tuf ngclient reference must accept exactly the steps marked "accept". The app's client must
reach the same outcome for every step.

Keys come from fixed, public seeds. They are test keys: nothing outside these vectors may trust them.
Ed25519 signatures are deterministic and every date is fixed, so regeneration is byte-for-byte reproducible.

    python3 publisher/release/tuf_vectors.py generate OUT_DIR   # OUT_DIR must not exist
    python3 publisher/release/tuf_vectors.py check [VECTOR_DIR]  # run the python-tuf reference

Needs the hash-pinned packages in publisher/release/requirements.txt.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.signer import CryptoSigner
from tuf.api import exceptions
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer
from tuf.ngclient import FetcherInterface, Updater

SCHEMA = 1
VECTORS = Path(__file__).resolve().parent / "vectors"
BASE_URL = "https://vectors.invalid/"
TARGET = "catalog.json"
VALID_UNTIL = datetime(2099, 12, 31, tzinfo=timezone.utc)
EXPIRED = datetime(2001, 1, 1, tzinfo=timezone.utc)
SEED_LABEL = b"Android Threat Scanner TUF test vector key; trust nowhere else: "
SERIALIZER = JSONSerializer(compact=False)
PAYLOAD_1 = b'{"generation":1,"note":"TUF test vector payload"}\n'
PAYLOAD_2 = b'{"generation":2,"note":"TUF test vector payload"}\n'


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _signer(name: str) -> CryptoSigner:
    seed = hashlib.sha256(SEED_LABEL + name.encode("ascii")).digest()
    return CryptoSigner(Ed25519PrivateKey.from_private_bytes(seed))


KEYS = {name: _signer(name) for name in (
    "root-1", "root-2", "root-3", "targets", "snapshot", "timestamp", "timestamp-2")}


def _signed(metadata: Metadata, *signers: str) -> bytes:
    for name in signers:
        metadata.sign(KEYS[name], append=True)
    return metadata.to_bytes(SERIALIZER)


def root(version: int, root_key: str, *signers: str, timestamp_key: str = "timestamp") -> bytes:
    """Root with one key per role (threshold 1), signed by the named keys."""
    body = Root(version=version, expires=VALID_UNTIL, consistent_snapshot=True)
    body.add_key(KEYS[root_key].public_key, Root.type)
    body.add_key(KEYS["targets"].public_key, Targets.type)
    body.add_key(KEYS["snapshot"].public_key, Snapshot.type)
    body.add_key(KEYS[timestamp_key].public_key, Timestamp.type)
    return _signed(Metadata(body), *signers)


def repository(payload: bytes, *, version: int = 1, roots: dict[int, bytes] | None = None,
               timestamp_expires: datetime = VALID_UNTIL, targets_signer: str = "targets",
               timestamp_signer: str = "timestamp", served_target: bytes | None = None) -> dict[str, bytes]:
    """One consistent-snapshot repository state, as file path -> bytes."""
    targets = Targets(version=version, expires=VALID_UNTIL)
    targets.targets[TARGET] = TargetFile.from_data(TARGET, payload, ["sha256"])
    targets_bytes = _signed(Metadata(targets), targets_signer)
    snapshot_bytes = _signed(Metadata(Snapshot(version=version, expires=VALID_UNTIL, meta={
        "targets.json": MetaFile(version=version, length=len(targets_bytes),
                                 hashes={"sha256": sha256(targets_bytes)})})), "snapshot")
    timestamp_bytes = _signed(Metadata(Timestamp(version=version, expires=timestamp_expires, snapshot_meta=MetaFile(
        version=version, length=len(snapshot_bytes), hashes={"sha256": sha256(snapshot_bytes)}))), timestamp_signer)
    files = {f"metadata/{number}.root.json": data for number, data in (roots or {1: ROOT_1}).items()}
    files["metadata/timestamp.json"] = timestamp_bytes
    files[f"metadata/{version}.snapshot.json"] = snapshot_bytes
    files[f"metadata/{version}.targets.json"] = targets_bytes
    files[f"targets/{sha256(payload)}.{TARGET}"] = payload if served_target is None else served_target
    return files


def mix_and_match() -> dict[str, bytes]:
    """Snapshot 2 names targets version 2 without hashes; the file served as 2.targets.json is targets 1."""
    old = repository(PAYLOAD_1, version=1)
    new = repository(PAYLOAD_2, version=2)
    snapshot_bytes = _signed(Metadata(Snapshot(version=2, expires=VALID_UNTIL, meta={
        "targets.json": MetaFile(version=2)})), "snapshot")
    timestamp_bytes = _signed(Metadata(Timestamp(version=2, expires=VALID_UNTIL, snapshot_meta=MetaFile(
        version=2, length=len(snapshot_bytes), hashes={"sha256": sha256(snapshot_bytes)}))), "timestamp")
    files = {path: data for path, data in new.items() if path.startswith("targets/")}
    files.update({path: data for path, data in old.items() if path.startswith("targets/")})
    files["metadata/1.root.json"] = ROOT_1
    files["metadata/timestamp.json"] = timestamp_bytes
    files["metadata/2.snapshot.json"] = snapshot_bytes
    files["metadata/2.targets.json"] = old["metadata/1.targets.json"]
    return files


ROOT_1 = root(1, "root-1", "root-1")


def accept(files, payload, why, target=TARGET):
    return {"files": files, "target": target, "expect": "accept", "sha256": sha256(payload), "why": why}


def reject(files, why, target=TARGET):
    return {"files": files, "target": target, "expect": "reject", "sha256": None, "why": why}


def vectors():
    """(name, description, steps). The order is the order of the index."""
    yield "valid", "A complete, correctly signed repository.", [
        accept(repository(PAYLOAD_1), PAYLOAD_1, "All metadata verifies and the target matches its listing.")]
    yield "update_after_restart", "A second refresh, after a restart, moves every role to version 2.", [
        accept(repository(PAYLOAD_1), PAYLOAD_1, "First refresh."),
        accept(repository(PAYLOAD_2, version=2), PAYLOAD_2, "Newer versions of every role are accepted.")]
    yield "targets_wrong_role", "targets.json is signed by the snapshot key instead of the targets key.", [
        reject(repository(PAYLOAD_1, targets_signer="snapshot"), "The targets role threshold is not met.")]
    yield "timestamp_expired", "timestamp.json expired in 2001.", [
        reject(repository(PAYLOAD_1, timestamp_expires=EXPIRED), "Expired timestamp metadata.")]
    yield "timestamp_rollback", "After trusting timestamp version 2, the repository serves version 1.", [
        accept(repository(PAYLOAD_1, version=2), PAYLOAD_1, "First refresh trusts timestamp version 2."),
        reject(repository(PAYLOAD_1, version=1), "Timestamp version 1 is older than the trusted version 2.")]
    yield "snapshot_targets_mix_and_match", "Snapshot 2 lists targets version 2, but 2.targets.json holds version 1.", [
        reject(mix_and_match(), "The targets version does not match the snapshot listing.")]
    root_2 = root(2, "root-2", "root-1", "root-2")
    root_3 = root(3, "root-3", "root-2", "root-3")
    yield "root_rotation", "Root rotates 1 -> 2 -> 3. Each new root is signed by the old and the new root key.", [
        accept(repository(PAYLOAD_1, roots={1: ROOT_1, 2: root_2, 3: root_3}), PAYLOAD_1,
               "Each rotation meets the thresholds of the trusted and the new root.")]
    yield "root_rotation_old_threshold", "Root 2 is signed only by its own new key.", [
        reject(repository(PAYLOAD_1, roots={1: ROOT_1, 2: root(2, "root-2", "root-2")}),
               "Root 2 lacks a signature from the trusted root 1 key.")]
    yield "root_rotation_new_threshold", "Root 2 is signed only by the old root key.", [
        reject(repository(PAYLOAD_1, roots={1: ROOT_1, 2: root(2, "root-2", "root-1")}),
               "Root 2 lacks a signature from its own root key.")]
    rotated = root(2, "root-2", "root-1", "root-2", timestamp_key="timestamp-2")
    yield ("root_rotation_withheld_after_restart", "Root 2 replaces the timestamp key. After a restart the "
           "repository withholds 2.root.json and serves a newer timestamp signed with the replaced key.", [
        accept(repository(PAYLOAD_2, version=2, roots={1: ROOT_1, 2: rotated}, timestamp_signer="timestamp-2"),
               PAYLOAD_2, "Rotation to root 2 and its new timestamp key."),
        reject(repository(PAYLOAD_1, version=3), "The persisted root 2 no longer trusts the replaced timestamp key.")])
    yield "target_unlisted", "The client asks for a target that targets.json does not list.", [
        reject(repository(PAYLOAD_1), "missing.json is not a listed target.", target="missing.json")]
    yield "target_length_mismatch", "The served target is one byte longer than its listing.", [
        reject(repository(PAYLOAD_1, served_target=PAYLOAD_1 + b" "), "Length differs from the listing.")]
    tampered = PAYLOAD_1.replace(b"generation\":1", b"generation\":7")
    yield "target_hash_mismatch", "The served target has the listed length but different bytes.", [
        reject(repository(PAYLOAD_1, served_target=tampered), "SHA-256 differs from the listing.")]


def _json(data) -> bytes:
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")


def generate(out: Path) -> None:
    """Writes every vector under out, which must not exist yet."""
    out = Path(out)
    if out.exists():
        raise SystemExit(f"{out} exists; choose a new directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp) / "vectors"
        names = []
        for name, description, steps in vectors():
            names.append(name)
            base = stage / name
            listed = []
            for number, step in enumerate(steps, 1):
                for path, data in step["files"].items():
                    file = base / f"step-{number}" / path
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_bytes(data)
                listed.append({"repository": f"step-{number}", "target": step["target"], "expect": step["expect"],
                               "sha256": step["sha256"], "why": step["why"]})
            (base / "trusted_root.json").write_bytes(ROOT_1)
            (base / "vector.json").write_bytes(_json({
                "schema": SCHEMA, "name": name, "description": description,
                "trusted_root": "trusted_root.json", "base_url": BASE_URL, "steps": listed}))
        # The same steps as one flat table, for clients that read no JSON (the JVM bridge test).
        rows = ["vector\tstep\trepository\ttarget\texpect\tsha256"]
        for name in names:
            spec = json.loads((stage / name / "vector.json").read_text(encoding="utf-8"))
            rows += [f"{name}\t{n}\t{step['repository']}\t{step['target']}\t{step['expect']}\t{step['sha256'] or '-'}"
                     for n, step in enumerate(spec["steps"], 1)]
        (stage / "steps.tsv").write_bytes(("\n".join(rows) + "\n").encode("ascii"))
        (stage / "index.json").write_bytes(_json({
            "schema": SCHEMA, "vectors": names,
            "keys": "Test-only Ed25519 keys from fixed public seeds in publisher/release/tuf_vectors.py."}))
        stage.rename(out)


class DirectoryFetcher(FetcherInterface):
    """Serves one repository state from disk. Anything outside it is HTTP 404."""

    def __init__(self, root_dir: Path):
        self.root_dir = Path(root_dir).resolve()

    def _fetch(self, url: str):
        parts = urlsplit(url)
        if f"{parts.scheme}://{parts.netloc}/" != BASE_URL:
            raise exceptions.DownloadHTTPError(f"unexpected origin in {url}", 404)
        path = (self.root_dir / parts.path.lstrip("/")).resolve()
        if self.root_dir not in path.parents or not path.is_file():
            raise exceptions.DownloadHTTPError(f"not found: {url}", 404)
        return iter([path.read_bytes()])


def run_reference(vector: Path) -> list[dict]:
    """Runs every step of one vector through python-tuf's ngclient, keeping trusted metadata between steps."""
    vector = Path(vector)
    spec = json.loads((vector / "vector.json").read_text(encoding="utf-8"))
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        metadata_dir, target_dir = Path(tmp) / "metadata", Path(tmp) / "targets"
        metadata_dir.mkdir()
        target_dir.mkdir()
        for number, step in enumerate(spec["steps"]):
            # Step 0 starts from the shipped root; later steps start from what the client persisted.
            bootstrap = (vector / spec["trusted_root"]).read_bytes() if number == 0 else None
            try:
                updater = Updater(str(metadata_dir), BASE_URL + "metadata/", str(target_dir), BASE_URL + "targets/",
                                  DirectoryFetcher(vector / step["repository"]), bootstrap=bootstrap)
                updater.refresh()
                info = updater.get_targetinfo(step["target"])
                if info is None:
                    raise LookupError(f"{step['target']} is not a listed target")
                path = updater.download_target(info, str(target_dir / f"step-{number + 1}.bin"))
                results.append({"outcome": "accept", "sha256": sha256(Path(path).read_bytes()), "error": None})
            except (exceptions.RepositoryError, exceptions.DownloadError, LookupError) as error:
                results.append({"outcome": "reject", "sha256": None, "error": type(error).__name__})
    return results


def check(vectors_dir: Path) -> int:
    index = json.loads((Path(vectors_dir) / "index.json").read_text(encoding="utf-8"))
    failures = 0
    for name in index["vectors"]:
        spec = json.loads((Path(vectors_dir) / name / "vector.json").read_text(encoding="utf-8"))
        for step, result in zip(spec["steps"], run_reference(Path(vectors_dir) / name)):
            ok = (step["expect"], step["sha256"]) == (result["outcome"], result["sha256"])
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name}/{step['repository']}: expected {step['expect']}, "
                  f"python-tuf {result['outcome']}" + (f" ({result['error']})" if result["error"] else ""))
    return 1 if failures else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("generate").add_argument("out", type=Path)
    commands.add_parser("check").add_argument("vectors", type=Path, nargs="?", default=VECTORS)
    args = parser.parse_args(argv)
    if args.command == "generate":
        generate(args.out)
        return 0
    return check(args.vectors)


if __name__ == "__main__":
    sys.exit(main())
