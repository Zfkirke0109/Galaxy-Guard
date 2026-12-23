"""Signs feed generations into a TUF repository (issue 06).

A bundle from build_catalog.py (catalog.json and the record lists it names) becomes the targets of one
top-level targets role: consistent snapshots, flat target names, a sha256 for every target and no
delegations, as the app's client requires (docs/Update_Client_Decision.md). Every publication moves the
targets, snapshot and timestamp versions forward by one, so no timestamp version is ever signed twice.
Everything is signed before anything is written, and only by keys that the repository's newest root names, because
every app refuses the rest. Target files are written first, then versioned metadata, then timestamp.json by atomic rename.

Signing goes through securesystemslib Signers named per role in a keys file, the signing backend boundary:

    {"schema": 1, "roles": {"root": {"threshold": 1, "keys": [{"keyid": ..., "public": {...}, "uri": ...}]}, ...}}

`file2:` URIs are private key files for disposable local repositories. Production keys would use a KMS or HSM
URI (gcpkms:, awskms:, azurekms:, hsm:) and never enter this repository; that is a maintainer decision.

    python3 publisher/release/sign_feed.py keys NEW_DIR        # ephemeral Ed25519 test keys and keys.json
    python3 publisher/release/sign_feed.py init --keys KEYS_JSON --repo NEW_DIR
    python3 publisher/release/sign_feed.py publish --keys KEYS_JSON --repo DIR --bundle BUNDLE_DIR
    python3 publisher/release/sign_feed.py refresh --keys KEYS_JSON --repo DIR   # re-sign snapshot and timestamp
    python3 publisher/release/sign_feed.py fixtures NEW_DIR    # the app's round-trip fixtures
    python3 publisher/release/sign_feed.py check-fixtures [DIR]  # run them through the python-tuf reference

Needs the hash-pinned packages in publisher/release/requirements.txt.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.signer import CryptoSigner, Signer, SSlibKey
from tuf.api import exceptions
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer
from tuf.ngclient import FetcherInterface, Updater

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from publisher.release import build_catalog  # noqa: E402

ROLES = ("root", "targets", "snapshot", "timestamp")
# Example lifetimes from docs/Daily_Updates.md.
LIFETIMES = {"root": timedelta(days=365), "targets": timedelta(days=30), "snapshot": timedelta(days=7),
             "timestamp": timedelta(hours=48)}
SERIALIZER = JSONSerializer(compact=False)
NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
CATALOG = build_catalog.CATALOG

FIXTURES = Path(__file__).resolve().parent / "feed-fixtures"
BASE_URL = "https://feed.invalid/"
FIXTURE_LABEL = b"Android Threat Scanner feed fixture key; trust nowhere else: "
FIXTURE_TIME = datetime(2026, 12, 1, tzinfo=timezone.utc)
VALID_UNTIL = datetime(2099, 12, 31, tzinfo=timezone.utc)
EXPIRED = datetime(2001, 1, 1, tzinfo=timezone.utc)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        raise ValueError("Times must carry a time zone")
    return moment.astimezone(timezone.utc).replace(microsecond=0)


@dataclass(frozen=True)
class RoleKeys:
    threshold: int
    signers: tuple[Signer, ...]


class Keyring:
    """Signers and thresholds for each top-level role."""

    def __init__(self, roles: dict[str, RoleKeys]):
        if set(roles) != set(ROLES):
            raise ValueError(f"A keyring names exactly the roles {ROLES}")
        for name, role in roles.items():
            if not 1 <= role.threshold <= len(role.signers):
                raise ValueError(f"The {name} threshold needs that many signers")
        self.roles = roles

    @classmethod
    def load(cls, path: Path) -> Keyring:
        config = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(config, dict) or config.get("schema") != 1 or not isinstance(config.get("roles"), dict):
            raise ValueError(f"{path} is not a schema 1 keys file")
        roles = {}
        for name, role in config["roles"].items():
            signers = tuple(Signer.from_priv_key_uri(key["uri"], SSlibKey.from_dict(key["keyid"], dict(key["public"])))
                            for key in role["keys"])
            roles[name] = RoleKeys(role["threshold"], signers)
        return cls(roles)

    def sign(self, role: str, metadata: Metadata) -> bytes:
        for signer in self.roles[role].signers:
            metadata.sign(signer, append=True)
        return metadata.to_bytes(SERIALIZER)


def generate_keys(directory: Path) -> Path:
    """Ephemeral Ed25519 test keys, one per role, in a new directory only its owner can read. Returns keys.json."""
    directory = Path(directory).absolute()
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError as error:
        raise ValueError(f"{directory} exists; choose a new directory") from error
    os.chmod(directory, 0o700)
    roles = {}
    for role in ROLES:
        signer = CryptoSigner.generate_ed25519()
        path = directory / f"{role}.pem"
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(signer.private_bytes)
        roles[role] = {"threshold": 1, "keys": [{"keyid": signer.public_key.keyid,
                                                 "public": signer.public_key.to_dict(), "uri": f"file2:{path}"}]}
    config = directory / "keys.json"
    config.write_text(json.dumps({"schema": 1, "roles": roles}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return config


def _replace(path: Path, data: bytes) -> None:
    """Writes path whole: a reader sees the old file or the new one, never part of either."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as file:
        file.write(data)
        temporary = Path(file.name)
    os.chmod(temporary, 0o644)  # A temporary file is its owner's alone, and a web server has to read this one.
    os.replace(temporary, path)


def init(repo: Path, keyring: Keyring, now: datetime, expires: datetime | None = None) -> bytes:
    """Writes root version 1 into a new repository directory and returns it: the root the app embeds."""
    repo = Path(repo)
    if repo.exists():
        raise ValueError(f"{repo} exists; choose a new directory")
    root = Root(version=1, expires=utc(expires or utc(now) + LIFETIMES["root"]), consistent_snapshot=True)
    for role in ROLES:
        for signer in keyring.roles[role].signers:
            root.add_key(signer.public_key, role)
        root.roles[role].threshold = keyring.roles[role].threshold
    data = keyring.sign("root", Metadata(root))
    (repo / "targets").mkdir(parents=True)
    _replace(repo / "metadata/1.root.json", data)
    return data


@dataclass
class State:
    root: Root
    targets: Metadata | None = None
    targets_bytes: bytes | None = None
    snapshot: Metadata | None = None
    timestamp: Metadata | None = None


def load(repo: Path) -> State:
    """The repository's newest root, and its current metadata, found through timestamp.json as a client would."""
    metadata = Path(repo) / "metadata"
    if not (metadata / "1.root.json").is_file():
        raise ValueError(f"{repo} has no root; run init first")
    newest = max(metadata.glob("*.root.json"), key=lambda path: int(path.name.partition(".")[0]))
    root = Metadata.from_bytes(newest.read_bytes()).signed
    if not (metadata / "timestamp.json").exists():
        return State(root)
    timestamp = Metadata.from_bytes((metadata / "timestamp.json").read_bytes())
    snapshot = Metadata.from_bytes((metadata / f"{timestamp.signed.snapshot_meta.version}.snapshot.json").read_bytes())
    targets_bytes = (metadata / f"{snapshot.signed.meta['targets.json'].version}.targets.json").read_bytes()
    return State(root, Metadata.from_bytes(targets_bytes), targets_bytes, snapshot, timestamp)


def _load_to_sign(repo: Path, now: datetime) -> State:
    state = load(repo)
    if state.root.is_expired(utc(now)):
        raise ValueError(f"The repository's root expired on {state.root.expires:%Y-%m-%d}, and no app accepts what is signed under it")
    return state


def current_catalog(repo: Path, state: State) -> bytes | None:
    if state.targets is None or CATALOG not in state.targets.signed.targets:
        return None
    digest = state.targets.signed.targets[CATALOG].hashes["sha256"]
    return (Path(repo) / "targets" / f"{digest}.{CATALOG}").read_bytes()


def check_bundle(files: dict[str, bytes]) -> int:
    """The bundle's generation, once its names, sizes and digests match its catalog."""
    for name in files:
        if not NAME.fullmatch(name):
            raise ValueError(f"Target names are flat lowercase file names, not {name!r}")
    if CATALOG not in files:
        raise ValueError(f"The bundle has no {CATALOG}")
    catalog = json.loads(files[CATALOG].decode("utf-8"))
    if not isinstance(catalog, dict) or catalog.get("schema") != build_catalog.SCHEMA:
        raise ValueError("Unsupported catalog schema")
    generation = catalog.get("generation")
    if type(generation) is not int or generation < 1:
        raise ValueError("The catalog has no valid generation")
    named = {CATALOG}
    for source in catalog.get("sources", []):
        target = source["target"]
        listing = files.get(target)
        if listing is None:
            raise ValueError(f"The bundle lacks {target}")
        if sha256(listing) != source["canonical_sha256"] or len(listing) != source["count"] * build_catalog.RECORD:
            raise ValueError(f"{target} does not match its catalog entry")
        named.add(target)
    if set(files) != named:
        raise ValueError(f"The catalog does not name {sorted(set(files) - named)}")
    return generation


def _signed(state: State, keyring: Keyring, role: str, signed: Targets | Snapshot | Timestamp) -> bytes:
    """One role's metadata file, once the repository's root accepts its signatures as an app would."""
    metadata = Metadata(signed)
    data = keyring.sign(role, metadata)
    try:
        state.root.verify_delegate(role, metadata.signed_bytes, metadata.signatures)
    except exceptions.UnsignedMetadataError as error:
        raise ValueError(f"The repository's root does not accept the {role} keys: {error}") from error
    return data


def _freshness(state: State, keyring: Keyring, targets_version: int, targets_bytes: bytes,
               expires: dict[str, datetime]) -> tuple[dict[str, bytes], dict[str, int]]:
    """The snapshot and the timestamp over one version of targets, in the order to write them, and their versions."""
    snapshot_version = (state.snapshot.signed.version if state.snapshot else 0) + 1
    snapshot = Snapshot(version=snapshot_version, expires=expires["snapshot"], meta={"targets.json": MetaFile(
        version=targets_version, length=len(targets_bytes), hashes={"sha256": sha256(targets_bytes)})})
    snapshot_bytes = _signed(state, keyring, "snapshot", snapshot)
    timestamp_version = (state.timestamp.signed.version if state.timestamp else 0) + 1
    timestamp = Timestamp(version=timestamp_version, expires=expires["timestamp"], snapshot_meta=MetaFile(
        version=snapshot_version, length=len(snapshot_bytes), hashes={"sha256": sha256(snapshot_bytes)}))
    files = {f"{snapshot_version}.snapshot.json": snapshot_bytes, "timestamp.json": _signed(state, keyring, "timestamp", timestamp)}
    return files, {"snapshot": snapshot_version, "timestamp": timestamp_version}


def _write(repo: Path, files: dict[str, bytes]) -> None:
    """Writes metadata files, in order. Versions come from the timestamp chain, so a file at a newer version is an
    unreferenced leftover of an interrupted run and no client has seen it."""
    for name, data in files.items():
        _replace(Path(repo) / "metadata" / name, data)


def _expiries(now: datetime, expires: dict[str, datetime] | None) -> dict[str, datetime]:
    return {role: utc((expires or {}).get(role) or utc(now) + LIFETIMES[role]) for role in ROLES}


def publish(repo: Path, files: dict[str, bytes], keyring: Keyring, now: datetime, *,
            expires: dict[str, datetime] | None = None, allow_regression: bool = False) -> dict[str, int]:
    """Signs a bundle as the repository's next state. Refuses an older generation, or the current generation
    with other content, unless allow_regression (test fixtures only). Returns the new versions."""
    repo = Path(repo)
    generation = check_bundle(files)
    state = _load_to_sign(repo, now)
    current = current_catalog(repo, state)
    if current is not None and not allow_regression:
        published = json.loads(current.decode("utf-8"))["generation"]
        if generation < published or (generation == published and files[CATALOG] != current):
            raise ValueError(f"Generation {generation} cannot replace published generation {published}")
    expiry = _expiries(now, expires)
    targets_version = (state.targets.signed.version if state.targets else 0) + 1
    targets = Targets(version=targets_version, expires=expiry["targets"])
    for name, data in sorted(files.items()):
        targets.targets[name] = TargetFile.from_data(name, data, ["sha256"])
    targets_bytes = _signed(state, keyring, "targets", targets)
    freshness, versions = _freshness(state, keyring, targets_version, targets_bytes, expiry)
    for name, data in sorted(files.items()):
        path = repo / "targets" / f"{sha256(data)}.{name}"
        if not path.exists():
            _replace(path, data)
        elif path.read_bytes() != data:
            raise ValueError(f"{path} holds other bytes")
    _write(repo, {f"{targets_version}.targets.json": targets_bytes, **freshness})
    return {"targets": targets_version, **versions}


def refresh(repo: Path, keyring: Keyring, now: datetime, *, expires: dict[str, datetime] | None = None) -> dict[str, int]:
    """Re-signs snapshot and timestamp over the current targets: the daily freshness step on unchanged days."""
    state = _load_to_sign(repo, now)
    if state.targets is None:
        raise ValueError(f"{repo} has nothing published yet")
    freshness, versions = _freshness(state, keyring, state.targets.signed.version, state.targets_bytes, _expiries(now, expires))
    _write(repo, freshness)
    return versions


class DirectoryFetcher(FetcherInterface):
    """Serves one repository directory at a base URL. Anything else is HTTP 404."""

    def __init__(self, directory: Path, base_url: str = BASE_URL):
        self.directory = Path(directory).resolve()
        self.base_url = base_url

    def _fetch(self, url: str):
        parts = urlsplit(url)
        if f"{parts.scheme}://{parts.netloc}/" != self.base_url:
            raise exceptions.DownloadHTTPError(f"unexpected origin in {url}", 404)
        path = (self.directory / parts.path.lstrip("/")).resolve()
        if self.directory not in path.parents or not path.is_file():
            raise exceptions.DownloadHTTPError(f"not found: {url}", 404)
        return iter([path.read_bytes()])


class ReferenceClient:
    """The python-tuf ngclient keeping trusted metadata in workdir between calls, as the app keeps its datastore."""

    def __init__(self, repo: Path, trusted_root: bytes, workdir: Path, base_url: str = BASE_URL):
        self.repo, self.root, self.base_url = Path(repo), trusted_root, base_url
        self.metadata, self.targets = Path(workdir) / "metadata", Path(workdir) / "targets"
        self.metadata.mkdir(parents=True, exist_ok=True)
        self.targets.mkdir(parents=True, exist_ok=True)
        self.calls = 0

    def fetch(self, names: list[str], repo: Path | None = None) -> list[bytes]:
        """Refreshes once, then returns the verified bytes of each named target."""
        self.calls += 1
        updater = Updater(str(self.metadata), self.base_url + "metadata/", str(self.targets),
                          self.base_url + "targets/", DirectoryFetcher(repo or self.repo, self.base_url),
                          bootstrap=self.root if not (self.metadata / "root.json").exists() else None)
        updater.refresh()
        fetched = []
        for number, name in enumerate(names):
            info = updater.get_targetinfo(name)
            if info is None:
                raise LookupError(f"{name} is not a listed target")
            path = updater.download_target(info, str(self.targets / f"call-{self.calls}-{number}"))
            fetched.append(Path(path).read_bytes())
        return fetched


def fixture_keys() -> Keyring:
    """Test keys from fixed, public seeds: nothing outside the fixtures may trust them."""
    return Keyring({role: RoleKeys(1, (CryptoSigner(Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(FIXTURE_LABEL + role.encode("ascii")).digest())),)) for role in ROLES})


def _digest(i: int) -> str:
    """A synthetic record: the SHA-256 of a label, never a real sample."""
    return sha256(f"synthetic record {i}".encode("ascii"))


def _bundle(generation: int, records: list[int], day: int, withdrawals=()) -> dict[str, bytes]:
    listing = "".join(d + "\n" for d in sorted(_digest(i) for i in records)).encode("ascii")
    entry = build_catalog.source_entry(
        "alpha", listing, revision=f"fixture-generation-{generation}", source_date=f"2026-12-0{day}T00:00:00Z",
        input_sha256=sha256(b"fixture input " + listing), license="CC0-1.0", attribution="Synthetic fixture data",
        upstream=BASE_URL + "alpha", transformation="Synthetic test digests; no real samples.",
        scope="Synthetic digests for the signed update round trip", independence_group="alpha")
    return {CATALOG: build_catalog.catalog(generation, [entry], list(withdrawals)), entry["target"]: listing}


def _copy_current(work: Path, directory: Path) -> bytes:
    """Copies the files a client needs for the repository's current state. Returns its catalog."""
    state = load(work)
    names = ["timestamp.json", f"{state.timestamp.signed.snapshot_meta.version}.snapshot.json",
             f"{state.snapshot.signed.meta['targets.json'].version}.targets.json"]
    names += sorted(p.name for p in (work / "metadata").glob("*.root.json"))
    for name in names:
        _replace(directory / "metadata" / name, (work / "metadata" / name).read_bytes())
    for name, info in state.targets.signed.targets.items():
        file = f"{info.hashes['sha256']}.{name}"
        _replace(directory / "targets" / file, (work / "targets" / file).read_bytes())
    return current_catalog(work, state)


def fixtures(out: Path) -> None:
    """Writes the signed update round-trip fixtures for the app's tests into out, which must not exist.

    Each step is a whole repository state that a client refreshes in order, keeping its trusted metadata:
    install A, see a tampered B refused, install B, ignore a replay of B, install C (which withdraws B's test
    indicator), refuse an older and a conflicting generation, refuse expired metadata, then recover.
    """
    out = Path(out)
    if out.exists():
        raise ValueError(f"{out} exists; choose a new directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    keys = fixture_keys()
    valid = dict.fromkeys(ROLES, VALID_UNTIL)
    a, b = _bundle(2, [1, 2], 1), _bundle(3, [1, 2, 3], 2)
    withdrawal = {"source": "alpha", "sha256": _digest(3), "reason": "Test indicator withdrawn",
                  "reviewer": "fixture-reviewer", "time": "2026-12-03T00:00:00Z"}
    c, conflict = _bundle(4, [1, 2], 3, [withdrawal]), _bundle(4, [1, 2, 5], 3)
    d = _bundle(5, [1], 4)

    def tamper(directory: Path) -> None:
        listed = directory / "targets" / f"{sha256(b['alpha.sha256'])}.alpha.sha256"
        listed.write_bytes(listed.read_bytes().replace(_digest(3).encode("ascii"), _digest(4).encode("ascii")))

    plan = [
        ("a", "Generation 2 replaces the bundled seed.", a, {}, None, "accept"),
        ("b-tampered", "Generation 3 adds a test indicator, but the served record file was altered.", b, {}, tamper,
         "reject"),
        ("b", "The same repository state, served intact.", None, {}, None, "accept"),
        ("b-replay", "Generation 3 again, under newer metadata versions.", b, {}, None, "accept"),
        ("c", "Generation 4 withdraws the test indicator.", c, {}, None, "accept"),
        ("older", "Generation 3 again after generation 4.", b, {"allow_regression": True}, None, "accept"),
        ("conflict", "A different generation 4.", conflict, {"allow_regression": True}, None, "accept"),
        ("expired", "Generation 5 under an expired timestamp.", d, {"expires": dict(valid, timestamp=EXPIRED)}, None,
         "reject"),
        ("d", "Generation 5 under valid metadata.", d, {}, None, "accept"),
    ]
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work, stage = Path(tmp) / "repository", Path(tmp) / "fixtures"
        root = init(work, keys, FIXTURE_TIME, expires=VALID_UNTIL)
        stage.mkdir()
        (stage / "trusted_root.json").write_bytes(root)
        steps = []
        for number, (name, description, files, options, change, outcome) in enumerate(plan, 1):
            if files is not None:
                publish(work, files, keys, FIXTURE_TIME, **({"expires": valid} | options))
            directory = stage / f"step-{number}"
            catalog = _copy_current(work, directory)
            if change is not None:
                change(directory)
            steps.append({"repository": directory.name, "name": name, "description": description, "tuf": outcome,
                          "generation": json.loads(catalog.decode("utf-8"))["generation"],
                          "catalog_sha256": sha256(catalog)})
        (stage / "index.json").write_text(json.dumps({
            "schema": 1, "base_url": BASE_URL, "trusted_root": "trusted_root.json", "steps": steps,
            "keys": "Test-only Ed25519 keys from fixed public seeds in publisher/release/sign_feed.py."},
            indent=2, sort_keys=True) + "\n", encoding="utf-8")
        stage.rename(out)


def check_fixtures(directory: Path = FIXTURES) -> list[dict]:
    """Runs every fixture step through python-tuf in order: refresh, read the catalog, then fetch it again with
    every record target it names, all from one trusted state."""
    directory = Path(directory)
    index = json.loads((directory / "index.json").read_text(encoding="utf-8"))
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        client = ReferenceClient(directory, (directory / index["trusted_root"]).read_bytes(), Path(tmp),
                                 index["base_url"])
        for step in index["steps"]:
            repository = directory / step["repository"]
            try:
                catalog = json.loads(client.fetch([CATALOG], repository)[0].decode("utf-8"))
                names = [CATALOG] + [source["target"] for source in catalog["sources"]]
                fetched = client.fetch(names, repository)
                results.append({"outcome": "accept", "catalog_sha256": sha256(fetched[0]), "error": None})
            except (exceptions.RepositoryError, exceptions.DownloadError, LookupError) as error:
                results.append({"outcome": "reject", "catalog_sha256": None, "error": type(error).__name__})
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("keys").add_argument("directory", type=Path)
    init_command = commands.add_parser("init")
    publish_command = commands.add_parser("publish")
    refresh_command = commands.add_parser("refresh")
    for command in (init_command, publish_command, refresh_command):
        command.add_argument("--keys", type=Path, required=True)
        command.add_argument("--repo", type=Path, required=True)
    publish_command.add_argument("--bundle", type=Path, required=True)
    commands.add_parser("fixtures").add_argument("out", type=Path)
    commands.add_parser("check-fixtures").add_argument("directory", type=Path, nargs="?", default=FIXTURES)
    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc)
    try:
        if args.command == "keys":
            print(generate_keys(args.directory))
        elif args.command == "init":
            print(sha256(init(args.repo, Keyring.load(args.keys), now)))
        elif args.command == "publish":
            bundle = {p.name: p.read_bytes() for p in sorted(args.bundle.iterdir()) if p.is_file()}
            print(json.dumps(publish(args.repo, bundle, Keyring.load(args.keys), now), sort_keys=True))
        elif args.command == "refresh":
            print(json.dumps(refresh(args.repo, Keyring.load(args.keys), now), sort_keys=True))
        elif args.command == "fixtures":
            fixtures(args.out)
        else:
            index = json.loads((args.directory / "index.json").read_text(encoding="utf-8"))
            failures = 0
            for step, result in zip(index["steps"], check_fixtures(args.directory)):
                ok = step["tuf"] == result["outcome"]
                failures += not ok
                print(f"{'ok  ' if ok else 'FAIL'} {step['repository']} ({step['name']}): expected {step['tuf']}, "
                      f"python-tuf {result['outcome']}" + (f" ({result['error']})" if result["error"] else ""))
            return 1 if failures else 0
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
