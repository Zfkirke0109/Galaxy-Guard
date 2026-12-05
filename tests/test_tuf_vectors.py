"""TUF update-client vectors (issue 03).

The file checks run with the standard library. The reference checks need python-tuf from
publisher/release/requirements.txt; without it they skip, unless TUF_REFERENCE_REQUIRED=1 (as in CI).
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
VECTORS = ROOT / "publisher/release/vectors"
EXPECTED = [
    "valid", "update_after_restart", "targets_wrong_role", "timestamp_expired", "timestamp_rollback",
    "snapshot_targets_mix_and_match", "root_rotation", "root_rotation_old_threshold",
    "root_rotation_new_threshold", "root_rotation_withheld_after_restart", "target_unlisted", "target_length_mismatch", "target_hash_mismatch",
]

try:
    from publisher.release import tuf_vectors
    MISSING = None
except ImportError as error:  # python-tuf, securesystemslib or cryptography is not installed
    tuf_vectors, MISSING = None, str(error)


def tree(base):
    return {str(p.relative_to(base)): p.read_bytes() for p in sorted(Path(base).rglob("*")) if p.is_file()}


class VectorFileTests(unittest.TestCase):
    def test_index_lists_every_planned_vector(self):
        index = json.loads((VECTORS / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(index["vectors"], EXPECTED)
        self.assertEqual(sorted(p.name for p in VECTORS.iterdir() if p.is_dir()), sorted(EXPECTED))

    def test_each_step_names_its_repository_and_outcome(self):
        outcomes = []
        for name in EXPECTED:
            spec = json.loads((VECTORS / name / "vector.json").read_text(encoding="utf-8"))
            self.assertEqual((spec["schema"], spec["name"]), (1, name))
            self.assertTrue((VECTORS / name / spec["trusted_root"]).is_file(), name)
            for step in spec["steps"]:
                self.assertTrue((VECTORS / name / step["repository"] / "metadata/timestamp.json").is_file(), name)
                self.assertIn(step["expect"], ("accept", "reject"))
                self.assertEqual(step["expect"] == "accept", step["sha256"] is not None, name)
                outcomes.append(step["expect"])
        self.assertEqual(outcomes.count("accept"), 6)
        self.assertEqual(outcomes.count("reject"), 10)

    def test_steps_table_matches_the_vector_files(self):
        lines = (VECTORS / "steps.tsv").read_text(encoding="ascii").splitlines()
        self.assertEqual(lines[0].split("\t"), ["vector", "step", "repository", "target", "expect", "sha256"])
        expected = []
        for name in EXPECTED:
            spec = json.loads((VECTORS / name / "vector.json").read_text(encoding="utf-8"))
            expected += [[name, str(n), s["repository"], s["target"], s["expect"], s["sha256"] or "-"]
                         for n, s in enumerate(spec["steps"], 1)]
        self.assertEqual([line.split("\t") for line in lines[1:]], expected)

    def test_vectors_hold_public_keys_only(self):
        for path, data in tree(VECTORS).items():
            text = data.decode("utf-8")
            self.assertNotIn("PRIVATE", text, path)
            self.assertNotIn('"private"', text, path)


class ReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if tuf_vectors is None:
            if os.environ.get("TUF_REFERENCE_REQUIRED") == "1":
                raise AssertionError("python-tuf reference required: " + MISSING)
            raise unittest.SkipTest("python-tuf not installed (publisher/release/requirements.txt): " + MISSING)

    def test_vectors_are_reproducible(self):
        with tempfile.TemporaryDirectory() as tmp:
            tuf_vectors.generate(Path(tmp) / "vectors")
            self.assertEqual(tree(Path(tmp) / "vectors"), tree(VECTORS))

    def test_vectors_match_reference(self):
        # python-tuf ngclient accepts exactly the steps marked accept, and delivers the listed bytes.
        for name in EXPECTED:
            spec = json.loads((VECTORS / name / "vector.json").read_text(encoding="utf-8"))
            results = tuf_vectors.run_reference(VECTORS / name)
            with self.subTest(vector=name):
                self.assertEqual([(s["expect"], s["sha256"]) for s in spec["steps"]],
                                 [(r["outcome"], r["sha256"]) for r in results], results)


if __name__ == "__main__":
    unittest.main()
