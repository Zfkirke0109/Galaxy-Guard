"""Feed generations (issue 06.1): catalog.json and the record targets it names, built from promoted candidates.

Standard library only. Signing is tested in tests/test_sign_feed.py.
"""
import hashlib
import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from publisher import build_feed
from publisher.release import build_catalog

SEED = ROOT / "seed"
DATE = "2026-12-01T00:00:00Z"
TRANSFORMATION = "Retained only the whole-file SHA256 column. Lowercased, deduplicated and sorted."


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def digest(i):
    """A synthetic record: the SHA-256 of a label, never a real sample."""
    return sha256(f"synthetic record {i}".encode("ascii"))


def canonical(*digests):
    return "".join(d + "\n" for d in sorted(digests)).encode("ascii")


def registry():
    """The real registry plus two enabled synthetic sources."""
    sources = build_feed.load_sources()
    for source, group in (("alpha", "alpha"), ("beta", "beta-group")):
        entry = dict(sources["echap"], id=source, license="CC0-1.0", attribution=f"Synthetic {source} authors",
                     scope=f"Synthetic {source} test digests", independence_group=group)
        sources[source] = entry
    return sources


class CatalogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.registry = registry()

    def candidate(self, name, records, source="alpha", withdrawals=(), listing=None, **meta):
        """A promoted candidate directory as publisher/build_feed.py writes one."""
        directory = self.tmp / name
        directory.mkdir()
        listing = canonical(*records) if listing is None else listing
        (directory / f"{source}.sha256").write_bytes(listing)
        provenance = {
            "schema": 1, "source": source, "license": "CC0-1.0", "attribution": f"Synthetic {source} authors",
            "upstream": f"https://example.invalid/{source}/blob/{'b' * 40}/list.csv", "revision": "b" * 40,
            "source_commit_utc": DATE, "raw_sha256": "c" * 64, "canonical_sha256": sha256(listing),
            "sqlite_sha256": "d" * 64, "rows_seen": len(records), "unique_hashes": len(records),
            "assessment": "listed", "transformation": TRANSFORMATION, "withdrawals": list(withdrawals),
        }
        provenance.update(meta)
        (directory / "provenance.json").write_text(json.dumps(provenance, ensure_ascii=False, indent=2) + "\n",
                                                   encoding="utf-8")
        return directory

    def build(self, *candidates, generation=2, **kwargs):
        return build_catalog.build(list(candidates), generation, registry=self.registry, **kwargs)

    @staticmethod
    def catalog(files):
        return json.loads(files[build_catalog.CATALOG].decode("utf-8"))

    def test_the_bundled_seed_is_generation_one(self):
        files = build_catalog.build([SEED], 1)
        self.assertEqual(sorted(files), ["catalog.json", "echap.sha256"])
        self.assertEqual(files["catalog.json"], (SEED / "catalog.json").read_bytes())
        self.assertEqual(files["echap.sha256"], (SEED / "echap.sha256").read_bytes())
        provenance = json.loads((SEED / "provenance.json").read_text(encoding="utf-8"))
        self.assertEqual(self.catalog(files), {
            "schema": 1, "generation": 1, "min_reader": 1, "data_as_of": "2026-10-20T19:19:33Z", "withdrawals": [],
            "sources": [{
                "id": "echap", "revision": provenance["revision"], "source_date": "2026-10-20T19:19:33Z",
                "input_sha256": provenance["raw_sha256"], "count": 3228,
                "canonical_sha256": "3544e17a80e5a7b8e8432ddcd3f6eb5b2fa1830bd045fcf7f93e1cfbf14224c7",
                "target": "echap.sha256", "license": "CC-BY-4.0",
                "attribution": "Julien Voisin and Tek for Échap, and repository contributors",
                "upstream": provenance["upstream"], "transformation": provenance["transformation"],
                "scope": "Exact whole-file SHA-256 values of Android surveillance (stalkerware) apps",
                "independence_group": "echap",
            }],
        })

    def test_the_catalog_is_stable_text(self):
        files = self.build(self.candidate("a", [digest(1)]))
        text = files["catalog.json"].decode("utf-8")
        self.assertEqual(text, json.dumps(self.catalog(files), ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        self.assertEqual(files, self.build(self.candidate("again", [digest(1)])))

    def test_each_source_names_its_own_flat_target(self):
        files = self.build(self.candidate("b", [digest(2)], source="beta"),
                           self.candidate("a", [digest(1), digest(3)], source="alpha"))
        catalog = self.catalog(files)
        self.assertEqual([s["id"] for s in catalog["sources"]], ["alpha", "beta"])
        self.assertEqual([s["target"] for s in catalog["sources"]], ["alpha.sha256", "beta.sha256"])
        self.assertEqual(files["alpha.sha256"], canonical(digest(1), digest(3)))
        self.assertEqual(catalog["sources"][1]["independence_group"], "beta-group")
        self.assertEqual(catalog["sources"][0]["count"], 2)
        self.assertEqual(catalog["sources"][0]["canonical_sha256"], sha256(canonical(digest(1), digest(3))))

    def test_a_source_appears_once(self):
        with self.assertRaisesRegex(ValueError, "more than once"):
            self.build(self.candidate("a", [digest(1)]), self.candidate("again", [digest(2)]))

    def test_candidates_must_match_their_provenance_and_the_registry(self):
        records = [digest(1), digest(2)]
        listing = canonical(*records)
        cases = {
            "list digest": dict(canonical_sha256="e" * 64),
            "count": dict(unique_hashes=3),
            "unsorted": dict(listing="".join(d + "\n" for d in sorted(records, reverse=True)).encode("ascii")),
            "uppercase": dict(listing=listing.upper()),
            "no final newline": dict(listing=listing[:-1]),
            "duplicate": dict(listing=canonical(records[0]) * 2),
            "license": dict(license="CC-BY-4.0"),
            "attribution": dict(attribution="Someone else"),
            "source date": dict(source_commit_utc="2026-12-01 00:00:00"),
            "revision": dict(revision="has space"),
            "input digest": dict(raw_sha256="not hex"),
            "transformation": dict(transformation=""),
            "upstream": dict(upstream="http://example.invalid/list.csv"),
            "schema": dict(schema=2),
        }
        for number, (name, change) in enumerate(cases.items()):
            with self.subTest(name), self.assertRaises(ValueError):
                given = dict(change)
                given.setdefault("canonical_sha256", sha256(given.get("listing", listing)))
                self.build(self.candidate(f"case-{number}", records, **given))
        with self.assertRaisesRegex(ValueError, "Unknown source"):
            self.build(self.candidate("unknown", records, source="gamma"))
        with self.assertRaisesRegex(ValueError, "not approved"):
            self.build(self.candidate("disabled", records, source="malwarebazaar"))
        with self.assertRaisesRegex(ValueError, "no records"):
            self.build(self.candidate("empty", []))

    def test_withdrawals_travel_with_the_generation(self):
        withdrawal = {"source": "alpha", "sha256": digest(9), "reason": "upstream correction",
                      "reviewer": "reviewer-1", "time": "2026-12-02T00:00:00Z"}
        catalog = self.catalog(self.build(self.candidate("a", [digest(1)], withdrawals=[withdrawal])))
        self.assertEqual(catalog["withdrawals"], [withdrawal])
        cases = {
            "still listed": dict(withdrawal, sha256=digest(1)),
            "other source": dict(withdrawal, source="beta"),
            "no reviewer": dict(withdrawal, reviewer=" "),
            "control character": dict(withdrawal, reason="line\nbreak"),
            # The app's \p{Cntrl} does not match it on a JVM. Android's does, so a phone would refuse the generation.
            "C1 control character": dict(withdrawal, reviewer="next" + chr(0x85) + "line"),
            "time": dict(withdrawal, time="yesterday"),
            "extra field": dict(withdrawal, note="x"),
        }
        for number, (name, bad) in enumerate(cases.items()):
            with self.subTest(name), self.assertRaises(ValueError):
                self.build(self.candidate(f"w-{number}", [digest(1)], withdrawals=[bad]))

    def test_generation_and_data_date_are_checked(self):
        candidate = self.candidate("a", [digest(1)])
        for generation in (0, -1, True, 2.0, "2"):
            with self.subTest(generation=generation), self.assertRaises(ValueError):
                self.build(candidate, generation=generation)
        self.assertEqual(self.catalog(self.build(candidate))["data_as_of"], DATE)
        later = "2026-12-05T04:23:00Z"
        self.assertEqual(self.catalog(self.build(candidate, data_as_of=later))["data_as_of"], later)
        for bad in ("2026-11-30T23:59:59Z", "2026-12-05"):
            with self.subTest(data_as_of=bad), self.assertRaises(ValueError):
                self.build(candidate, data_as_of=bad)

    def test_reader_one_limits(self):
        with patch.object(build_catalog, "MAX_RECORDS", 2), self.assertRaisesRegex(ValueError, "records"):
            self.build(self.candidate("big", [digest(1), digest(2), digest(3)]))
        with patch.object(build_catalog, "MAX_SOURCES", 1), self.assertRaisesRegex(ValueError, "sources"):
            self.build(self.candidate("a", [digest(1)]), self.candidate("b", [digest(2)], source="beta"))
        # A reader-1 app holds a generation's record files in memory, at most 32 MiB together.
        self.assertEqual(build_catalog.MAX_GENERATION_BYTES, 32 * 1024 * 1024)
        two = [self.candidate("c", [digest(1)]), self.candidate("d", [digest(2)], source="beta")]
        with patch.object(build_catalog, "MAX_GENERATION_BYTES", 129), self.assertRaisesRegex(ValueError, "bytes"):
            self.build(*two)
        with patch.object(build_catalog, "MAX_GENERATION_BYTES", 130):
            self.assertIn("beta.sha256", self.build(*two))
        # Withdrawals make the catalog itself grow, and the app does not download a larger one either.
        size = len(self.build(*two)[build_catalog.CATALOG])
        with patch.object(build_catalog, "MAX_CATALOG_BYTES", size - 1), self.assertRaisesRegex(ValueError, f"catalog.json has {size} bytes"):
            self.build(*two)
        with patch.object(build_catalog, "MAX_CATALOG_BYTES", size):
            self.build(*two)
        app = (ROOT / "app/src/main/java/com/zfkirke0109/threatscanner/updates/UpdateRepository.kt").read_text("utf-8")
        self.assertEqual({"MAX_CATALOG_BYTES": build_catalog.MAX_CATALOG_BYTES, "MAX_DOWNLOAD_BYTES": build_catalog.MAX_GENERATION_BYTES},
                         {name: int(mib) << 20 for name, mib in re.findall(r"const val (MAX_\w+_BYTES) = (\d+)L shl 20", app)})

    def test_the_bundle_is_written_whole_into_a_new_directory(self):
        files = self.build(self.candidate("a", [digest(1)]))
        out = self.tmp / "bundle"
        build_catalog.write(files, out)
        self.assertEqual({p.name: p.read_bytes() for p in out.iterdir()}, files)
        with self.assertRaises(ValueError):
            build_catalog.write(files, out)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["a", "bundle"])

    def test_the_command_line_builds_the_seed_bundle(self):
        out = self.tmp / "seed-bundle"
        command = ["--generation", "1", "--candidate", str(SEED), "--out", str(out)]
        with redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(build_catalog.main(command), 0)
        self.assertIn(sha256((SEED / "catalog.json").read_bytes()), stdout.getvalue())
        self.assertEqual((out / "catalog.json").read_bytes(), (SEED / "catalog.json").read_bytes())
        self.assertEqual((out / "echap.sha256").read_bytes(), (SEED / "echap.sha256").read_bytes())
        with redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(build_catalog.main(command), 1)
        self.assertIn("exists", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
