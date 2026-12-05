"""Test-only trust stays out of the app (issue 06).

The signed feed fixtures are signed by keys derived from public seeds, so anyone can sign with them. Their root,
key IDs, public keys and placeholder host must never appear in what the app ships: app/src/main, the debug and
release source sets, or the bundled seed. Standard library only.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "publisher/release/feed-fixtures"
SHIPPED = [ROOT / "app/src/main", ROOT / "app/src/debug", ROOT / "app/src/release", ROOT / "seed"]


def needles(root_file=FIXTURES / "trusted_root.json"):
    """The fixture root's key IDs and public keys, and the placeholder repository host."""
    signed = json.loads(root_file.read_text(encoding="utf-8"))["signed"]
    found = {"feed.invalid"}
    for keyid, key in signed["keys"].items():
        found |= {keyid, key["keyval"]["public"]}
    return found


def leaks(directories, words):
    """(path, word) for each word found in any file under the directories."""
    hits = []
    for directory in directories:
        for path in sorted(p for p in Path(directory).rglob("*") if p.is_file()):
            data = path.read_bytes()
            hits += [(str(path.relative_to(ROOT) if path.is_relative_to(ROOT) else path), w)
                     for w in sorted(words) if w.encode("utf-8") in data]
    return hits


class FixtureIsolationTests(unittest.TestCase):
    def test_the_fixture_root_is_what_the_test_feed_trusts(self):
        words = needles()
        self.assertEqual(len(words), 9)  # four role keys, their public halves, and the host
        index = json.loads((FIXTURES / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(index["base_url"], "https://feed.invalid/")

    def test_no_fixture_trust_ships_in_the_app(self):
        self.assertEqual(leaks([d for d in SHIPPED if d.exists()], needles()), [])

    def test_the_check_finds_a_planted_key(self):
        keyid = sorted(needles() - {"feed.invalid"})[0]
        with tempfile.TemporaryDirectory() as tmp:
            planted = Path(tmp) / "res/raw/root.json"
            planted.parent.mkdir(parents=True)
            planted.write_text(json.dumps({"keyids": [keyid]}), encoding="utf-8")
            self.assertEqual(leaks([tmp], needles()), [(str(planted), keyid)])


if __name__ == "__main__":
    sys.exit(unittest.main())
