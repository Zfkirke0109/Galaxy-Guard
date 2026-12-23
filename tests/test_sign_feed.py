"""Signed feed repositories (issue 06.1): python-tuf signs what build_catalog.py builds.

Needs python-tuf from publisher/release/requirements.txt; without it these tests skip, unless
TUF_REFERENCE_REQUIRED=1 (as in CI).
"""
import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from publisher.release import build_catalog

FIXTURES = ROOT / "publisher/release/feed-fixtures"
# python-tuf's client goes by the real clock, so a feed signed with a fixed date would stop verifying after 48 hours.
NOW = datetime.now(timezone.utc).replace(microsecond=0)

try:
    from publisher.release import sign_feed
    from tuf.api.metadata import Metadata
    MISSING = None
except ImportError as error:  # python-tuf, securesystemslib or cryptography is not installed
    sign_feed, MISSING = None, str(error)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def digest(i):
    return sha256(f"synthetic record {i}".encode("ascii"))


def tree(base):
    return {str(p.relative_to(base)): p.read_bytes() for p in sorted(Path(base).rglob("*")) if p.is_file()}


def bundle(generation, *records, source="alpha", withdrawals=()):
    listing = "".join(d + "\n" for d in sorted(records)).encode("ascii")
    entry = build_catalog.source_entry(
        source, listing, revision=f"rev-{generation}", source_date="2026-12-01T00:00:00Z",
        input_sha256=sha256(listing), license="CC0-1.0", attribution="Synthetic test authors",
        upstream="https://example.invalid/alpha", transformation="Synthetic test records.",
        scope="Synthetic test digests", independence_group=source)
    return {"catalog.json": build_catalog.catalog(generation, [entry], list(withdrawals)), entry["target"]: listing}


@unittest.skipIf(MISSING and os.environ.get("TUF_REFERENCE_REQUIRED") != "1", f"python-tuf missing: {MISSING}")
class SignFeedTests(unittest.TestCase):
    def setUp(self):
        if MISSING:
            self.fail(f"TUF_REFERENCE_REQUIRED=1 but python-tuf is missing: {MISSING}")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.keys = sign_feed.Keyring.load(sign_feed.generate_keys(self.tmp / "keys"))
        self.repo = self.tmp / "repo"
        sign_feed.init(self.repo, self.keys, NOW)

    def client(self):
        """A python-tuf client that keeps its trusted metadata between refreshes, like the app."""
        return sign_feed.ReferenceClient(self.repo, (self.repo / "metadata/1.root.json").read_bytes(), self.tmp / "client")

    def test_ephemeral_keys_stay_in_their_directory(self):
        keys = self.tmp / "keys"
        self.assertEqual(stat.S_IMODE(keys.stat().st_mode), 0o700)
        self.assertEqual(sorted(p.name for p in keys.iterdir()),
                         ["keys.json", "root.pem", "snapshot.pem", "targets.pem", "timestamp.pem"])
        for role in sign_feed.ROLES:
            self.assertEqual(stat.S_IMODE((keys / f"{role}.pem").stat().st_mode), 0o600, role)
        config = json.loads((keys / "keys.json").read_text(encoding="utf-8"))
        uris = [key["uri"] for role in config["roles"].values() for key in role["keys"]]
        self.assertEqual(sorted(uris), sorted(f"file2:{keys / role}.pem" for role in sign_feed.ROLES))
        with self.assertRaises(ValueError):
            sign_feed.generate_keys(keys)
        sign_feed.publish(self.repo, bundle(2, digest(1)), self.keys, NOW)
        for name, data in tree(self.repo).items():
            self.assertNotIn(b"PRIVATE KEY", data, name)

    def test_a_published_generation_verifies_with_python_tuf(self):
        files = bundle(2, digest(1), digest(2))
        sign_feed.publish(self.repo, files, self.keys, NOW)
        fetched = self.client().fetch(["catalog.json", "alpha.sha256"])
        self.assertEqual(fetched, [files["catalog.json"], files["alpha.sha256"]])
        targets = Metadata.from_bytes((self.repo / "metadata/1.targets.json").read_bytes()).signed
        self.assertEqual(sorted(targets.targets), ["alpha.sha256", "catalog.json"])
        for name, info in targets.targets.items():
            self.assertEqual(info.hashes, {"sha256": sha256(files[name])})
            self.assertEqual((self.repo / "targets" / f"{sha256(files[name])}.{name}").read_bytes(), files[name])
        self.assertIsNone(targets.delegations)

    def test_every_publication_moves_each_version_forward(self):
        client = self.client()
        for number, files in enumerate([bundle(2, digest(1)), bundle(3, digest(1), digest(2)), bundle(3, digest(1), digest(2))], 1):
            versions = sign_feed.publish(self.repo, files, self.keys, NOW)
            self.assertEqual(versions, {"targets": number, "snapshot": number, "timestamp": number})
            self.assertEqual(client.fetch(["catalog.json"]), [files["catalog.json"]])
        names = sorted(p.name for p in (self.repo / "metadata").iterdir())
        self.assertEqual(names, ["1.root.json", "1.snapshot.json", "1.targets.json", "2.snapshot.json",
                                 "2.targets.json", "3.snapshot.json", "3.targets.json", "timestamp.json"])
        timestamp = Metadata.from_bytes((self.repo / "metadata/timestamp.json").read_bytes()).signed
        self.assertEqual(timestamp.version, 3)

    def test_the_publisher_refuses_a_regression(self):
        sign_feed.publish(self.repo, bundle(3, digest(1)), self.keys, NOW)
        before = tree(self.repo)
        for name, files in {"older": bundle(2, digest(1)), "same generation, new content": bundle(3, digest(2))}.items():
            with self.subTest(name), self.assertRaises(ValueError):
                sign_feed.publish(self.repo, files, self.keys, NOW)
            self.assertEqual(tree(self.repo), before)
        sign_feed.publish(self.repo, bundle(3, digest(1)), self.keys, NOW)  # an identical replay is allowed
        sign_feed.publish(self.repo, bundle(2, digest(1)), self.keys, NOW, allow_regression=True)
        self.assertEqual(self.client().fetch(["catalog.json"]), [bundle(2, digest(1))["catalog.json"]])

    def test_metadata_lifetimes(self):
        sign_feed.publish(self.repo, bundle(2, digest(1)), self.keys, NOW)
        expires = {name: Metadata.from_bytes((self.repo / "metadata" / name).read_bytes()).signed.expires
                   for name in ("1.root.json", "1.targets.json", "1.snapshot.json", "timestamp.json")}
        self.assertEqual(expires, {"1.root.json": NOW + timedelta(days=365), "1.targets.json": NOW + timedelta(days=30),
                                   "1.snapshot.json": NOW + timedelta(days=7), "timestamp.json": NOW + timedelta(hours=48)})

    def test_a_bundle_must_match_its_catalog(self):
        good = bundle(2, digest(1), digest(2))
        cases = {
            "no catalog": {"alpha.sha256": good["alpha.sha256"]},
            "record bytes": dict(good, **{"alpha.sha256": good["alpha.sha256"][:65]}),
            "missing record target": {"catalog.json": good["catalog.json"]},
            "unlisted extra file": dict(good, **{"extra.sha256": good["alpha.sha256"]}),
            "nested name": dict(good, **{"dir/alpha.sha256": good["alpha.sha256"]}),
            "catalog schema": dict(good, **{"catalog.json": good["catalog.json"].replace(b'"schema": 1', b'"schema": 2')}),
        }
        for name, files in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                sign_feed.publish(self.repo, files, self.keys, NOW)
        self.assertFalse((self.repo / "metadata/timestamp.json").exists())

    def test_refresh_re_signs_freshness_metadata_only(self):
        files = bundle(2, digest(1))
        sign_feed.publish(self.repo, files, self.keys, NOW)
        client = self.client()
        client.fetch(["catalog.json"])
        later = NOW + timedelta(days=1)
        self.assertEqual(sign_feed.refresh(self.repo, self.keys, later), {"snapshot": 2, "timestamp": 2})
        timestamp = Metadata.from_bytes((self.repo / "metadata/timestamp.json").read_bytes()).signed
        self.assertEqual((timestamp.version, timestamp.expires), (2, later + timedelta(hours=48)))
        snapshot = Metadata.from_bytes((self.repo / "metadata/2.snapshot.json").read_bytes()).signed
        self.assertEqual(snapshot.meta["targets.json"].version, 1)
        self.assertEqual(client.fetch(["catalog.json"]), [files["catalog.json"]])

    def refused(self, message, action):
        """The action ends with this message and leaves the repository as it was."""
        before = tree(self.repo)
        with self.assertRaisesRegex(ValueError, message):
            action()
        self.assertEqual(before, tree(self.repo))

    def test_only_keys_that_the_repositorys_root_names_sign(self):
        """Every app would refuse a feed that other keys signed, and the publisher would be the last to hear of it."""
        sign_feed.publish(self.repo, bundle(2, digest(1)), self.keys, NOW)
        others = sign_feed.Keyring.load(sign_feed.generate_keys(self.tmp / "others")).roles
        for role in ("targets", "snapshot", "timestamp"):
            keys = sign_feed.Keyring({**self.keys.roles, role: others[role]})
            with self.subTest(role):
                self.refused(f"root does not accept the {role} keys", lambda: sign_feed.publish(self.repo, bundle(3, digest(1)), keys, NOW))
                if role != "targets":
                    self.refused(f"root does not accept the {role} keys", lambda: sign_feed.refresh(self.repo, keys, NOW))

    def test_the_newest_root_says_which_keys_sign(self):
        sign_feed.publish(self.repo, bundle(2, digest(1)), self.keys, NOW)
        client = self.client()
        client.fetch(["catalog.json"])
        others = sign_feed.Keyring.load(sign_feed.generate_keys(self.tmp / "others")).roles
        root = Metadata.from_bytes((self.repo / "metadata/1.root.json").read_bytes())
        for root.signed.version in range(2, 11):  # by name, "10.root.json" would come before "9.root.json"
            if root.signed.version == 10:
                root.signed.revoke_key(self.keys.roles["timestamp"].signers[0].public_key.keyid, "timestamp")
                root.signed.add_key(others["timestamp"].signers[0].public_key, "timestamp")
            root.sign(self.keys.roles["root"].signers[0])
            (self.repo / f"metadata/{root.signed.version}.root.json").write_bytes(root.to_bytes())
        self.refused("root does not accept the timestamp keys", lambda: sign_feed.refresh(self.repo, self.keys, NOW))
        keys = sign_feed.Keyring({**self.keys.roles, "timestamp": others["timestamp"]})
        sign_feed.publish(self.repo, bundle(3, digest(1)), keys, NOW)
        self.assertEqual([bundle(3, digest(1))["catalog.json"]], client.fetch(["catalog.json"]))

    def test_nothing_is_signed_under_an_expired_root(self):
        sign_feed.publish(self.repo, bundle(2, digest(1)), self.keys, NOW)
        end = NOW + sign_feed.LIFETIMES["root"]
        self.refused("root expired on", lambda: sign_feed.publish(self.repo, bundle(3, digest(1)), self.keys, end))
        self.refused("root expired on", lambda: sign_feed.refresh(self.repo, self.keys, end))
        self.assertEqual({"snapshot": 2, "timestamp": 2}, sign_feed.refresh(self.repo, self.keys, end - timedelta(seconds=1)))

    def test_a_client_finds_a_whole_feed_at_every_moment_of_a_publication(self):
        old, new = bundle(2, digest(1)), bundle(3, digest(1), digest(2))
        sign_feed.publish(self.repo, old, self.keys, NOW)
        replace, seen = sign_feed._replace, []

        def watched(path, data):
            replace(path, data)
            with tempfile.TemporaryDirectory() as directory:
                client = sign_feed.ReferenceClient(self.repo, (self.repo / "metadata/1.root.json").read_bytes(), Path(directory))
                seen.append(client.fetch(["catalog.json", "alpha.sha256"]))
        with mock.patch.object(sign_feed, "_replace", watched):
            sign_feed.publish(self.repo, new, self.keys, NOW)
        # Two targets and the metadata of two roles come first. The timestamp turns to the new state.
        self.assertEqual([[old["catalog.json"], old["alpha.sha256"]]] * 4 + [[new["catalog.json"], new["alpha.sha256"]]], seen)

    def test_a_web_server_can_read_what_is_published(self):
        """A temporary file is its owner's alone, and a web server mostly runs as someone else."""
        sign_feed.publish(self.repo, bundle(2, digest(1)), self.keys, NOW)
        self.assertEqual({0o644}, {stat.S_IMODE(path.stat().st_mode) for path in self.repo.rglob("*") if path.is_file()})

    def test_the_round_trip_fixtures_regenerate_byte_for_byte(self):
        out = self.tmp / "fixtures"
        sign_feed.fixtures(out)
        self.assertEqual(tree(out), tree(FIXTURES))

    def test_python_tuf_reaches_each_fixture_steps_outcome(self):
        index = json.loads((FIXTURES / "index.json").read_text(encoding="utf-8"))
        results = sign_feed.check_fixtures(FIXTURES)
        self.assertEqual([step["tuf"] for step in index["steps"]], [result["outcome"] for result in results])
        self.assertEqual([s["tuf"] for s in index["steps"]],
                         ["accept", "reject", "accept", "accept", "accept", "accept", "accept", "reject", "accept"])


if __name__ == "__main__":
    unittest.main()
