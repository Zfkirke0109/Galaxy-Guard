"""Issue 12: the evaluation contract, on synthetic rows only. No sample is fetched, opened or run."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import evaluate  # noqa: E402

SCHEMA = json.loads((ROOT / "evaluation/results-schema.json").read_text(encoding="utf-8"))
METRICS = ["coverage", "coverage_benign", "coverage_malicious", "false_alerts_per_eligible_benign", "fpr_completed_high",
           "precision_high", "recall_end_to_end_high", "review_rate_completed_benign"]


def digest(i):
    """A synthetic digest: no real file has it."""
    return "%064x" % (0xA7500000 + i)


def row(unit, truth, decision, **extra):
    return {"unit_id": unit, "truth": truth, "decision": decision, **extra}


def freeze(**changes):
    manifest = {
        "claim": "Android APK file detection, synthetic contract test",
        "commit": "0" * 40,
        "apk_sha256": "1" * 64,
        "rules_revision": 1,
        "database_generation": 1,
        "source_revisions": ["echap 426156175adc84af7fbdd41486c046f9ecb40436"],
        "cutoff": "2026-06-30",
        "frozen_at": "2026-07-01T00:00:00Z",
    }
    manifest.update(changes)
    return manifest


def corpus(benign=4000, malicious=500, found=450, **extra):
    """A synthetic holdout large enough for the declared gates: every unit complete, first seen after the cutoff."""
    rows = [row("b%d" % i, "benign", "none", coverage="complete", sha256=digest(i), first_seen="2026-07-02", **extra)
            for i in range(benign)]
    rows += [row("m%d" % i, "malicious", "high" if i < found else "none", coverage="complete", category="malware",
                 finding_category="malware" if i < found else "", sha256=digest(100000 + i), first_seen="2026-07-02",
                 **extra) for i in range(malicious)]
    return rows


class EvaluationContractTest(unittest.TestCase):
    def report(self, rows, **options):
        options.setdefault("replicates", 200)
        result = evaluate.report(rows, **options)
        evaluate.check(result, SCHEMA)
        return result

    # The leakage audit

    def test_an_identical_binary_is_one_row(self):
        rows = [row("a", "benign", "none", sha256=digest(1)), row("b", "malicious", "high", sha256=digest(1))]
        with self.assertRaisesRegex(ValueError, "digest"):
            self.report(rows)

    def test_a_cluster_in_both_cohorts_leaks(self):
        rows = [row("a", "malicious", "high", cohort="dev", cluster="family-1"),
                row("b", "malicious", "high", cohort="test", cluster="family-1")]
        with self.assertRaisesRegex(ValueError, "cluster"):
            self.report(rows)

    def test_the_holdout_is_later_than_the_cutoff(self):
        cases = [
            [row("a", "benign", "none", cohort="dev", first_seen="2026-07-01")],
            [row("a", "benign", "none", cohort="test", first_seen="2026-06-30")],
            [row("a", "benign", "none", cohort="test")],
            [row("a", "benign", "none", cohort="dev")],
        ]
        for rows in cases:
            with self.assertRaisesRegex(ValueError, "cutoff|first_seen"):
                self.report(rows, freeze=freeze())
        result = self.report([row("a", "benign", "none", cohort="dev", first_seen="2026-06-30"),
                              row("b", "benign", "none", cohort="test", first_seen="2026-07-01")], freeze=freeze())
        self.assertEqual(result["leakage"]["cutoff"], "2026-06-30")

    def test_without_a_freeze_the_cutoff_is_not_checked(self):
        result = self.report([row("a", "benign", "none", cohort="dev", first_seen="2026-07-01")])
        self.assertIsNone(result["leakage"]["cutoff"])
        self.assertIsNone(result["freeze"])

    def test_with_the_feed_every_row_needs_a_digest(self):
        with self.assertRaisesRegex(ValueError, "sha256"):
            self.report([row("a", "benign", "none")], feed={digest(1)})

    def test_overlap_with_the_feed_is_recorded_and_sliced(self):
        rows = [
            row("known", "malicious", "high", sha256=digest(1), cluster="f1"),
            row("sibling", "malicious", "none", sha256=digest(2), cluster="f1"),
            row("new", "malicious", "incomplete", sha256=digest(3), cluster="f2"),
            row("benign-known", "benign", "high", sha256=digest(4)),
            row("benign", "benign", "none", sha256=digest(5)),
            row("dev", "malicious", "high", cohort="dev", sha256=digest(6), cluster="f3"),
        ]
        result = self.report(rows, feed={digest(1), digest(4), digest(6)})
        self.assertEqual(result["leakage"]["feed_overlap"], {"benign": 1, "malicious": 1, "unknown": 0})
        slices = result["cohorts"]["test"]["slices"]
        self.assertEqual({name: s["units"] for name, s in slices.items()},
                         {"known": 2, "unseen-hash": 1, "unseen-family": 2})
        self.assertEqual(slices["known"]["metrics"]["recall_end_to_end_high"]["value"], 1)
        self.assertEqual(slices["unseen-hash"]["metrics"]["recall_end_to_end_high"]["value"], 0)
        self.assertEqual(slices["unseen-family"]["metrics"]["coverage_malicious"]["value"], 0)
        self.assertIsNone(result["cohorts"]["dev"]["slices"])

    # Denominators

    def test_incomplete_and_unreadable_units_stay_in_their_denominators(self):
        rows = [row("a", "malicious", "high"), row("b", "malicious", "incomplete"),
                row("c", "benign", "incomplete"), row("d", "benign", "none")]
        metrics = self.report(rows)["cohorts"]["test"]["metrics"]
        self.assertEqual((metrics["recall_end_to_end_high"]["events"], metrics["recall_end_to_end_high"]["n"]), (1, 2))
        self.assertEqual((metrics["coverage"]["events"], metrics["coverage"]["n"]), (2, 4))
        self.assertEqual(metrics["coverage_benign"]["n"], 2)
        self.assertEqual(metrics["fpr_completed_high"]["n"], 1)

    def test_undefined_metrics_are_null(self):
        result = self.report([row("a", "malicious", "none", cohort="dev")])
        self.assertIsNone(result["cohorts"]["test"])
        for name, gate in result["gates"].items():
            self.assertIsNone(gate["estimate"], name)
            self.assertFalse(gate["passed"], name)
        dev = result["cohorts"]["dev"]["metrics"]
        self.assertIsNone(dev["precision_high"]["value"])
        self.assertIsNone(dev["precision_high"]["wilson95"])
        self.assertIsNone(dev["precision_high"]["bootstrap95"])
        self.assertEqual(dev["precision_high"]["bootstrap_undefined"], 200)

    def test_a_high_alert_with_partial_coverage_counts_against_the_false_alert_gate(self):
        rows = corpus()
        rows[0] = row("b0", "benign", "high", coverage="partial", finding_category="malware", sha256=digest(0),
                      first_seen="2026-07-02")
        result = self.report(rows, feed=set(), freeze=freeze())
        metrics = result["cohorts"]["test"]["metrics"]
        self.assertEqual(metrics["fpr_completed_high"]["events"], 0)
        self.assertEqual(metrics["false_alerts_per_eligible_benign"]["events"], 1)
        self.assertEqual(metrics["precision_high"]["events"], 450)
        self.assertEqual(metrics["precision_high"]["n"], 451)
        gate = result["gates"]["false_alerts"]
        self.assertGreater(gate["estimate"], metrics["fpr_completed_high"]["wilson95"][1])
        self.assertFalse(gate["passed"])
        self.assertIn("false_alerts", result["not_met"])
        self.assertFalse(result["release_gates_met"])

    def test_a_corpus_too_small_does_not_support_release(self):
        result = self.report(corpus(benign=50, malicious=50, found=50), feed=set(), freeze=freeze())
        gates = result["gates"]
        self.assertEqual(gates["false_alerts"]["units"], 50)
        self.assertEqual(gates["false_alerts"]["minimum_units"], 4000)
        self.assertFalse(gates["false_alerts"]["passed"])
        self.assertFalse(gates["sensitivity_high"]["passed"])
        self.assertFalse(result["release_gates_met"])
        self.assertEqual(result["not_met"], ["precision_high", "false_alerts", "sensitivity_high"])

    def test_a_corpus_that_meets_every_gate(self):
        result = self.report(corpus(), feed=set(), freeze=freeze())
        self.assertEqual({name: gate["passed"] for name, gate in result["gates"].items()},
                         {"precision_high": True, "false_alerts": True, "sensitivity_high": True, "coverage": True,
                          "review_burden": True})
        self.assertTrue(result["release_gates_met"])
        self.assertEqual(result["not_met"], [])

    def test_gates_need_a_freeze_and_the_feed(self):
        for options, missing in (({"freeze": freeze()}, "feed"), ({"feed": set()}, "freeze")):
            result = self.report(corpus(), **options)
            self.assertEqual(result["not_met"], [missing])
            self.assertFalse(result["release_gates_met"])

    def test_coverage_is_judged_by_the_weaker_class(self):
        rows = corpus()
        for r in rows[-20:]:
            r.update(decision="incomplete", coverage="unreadable")
        result = self.report(rows, feed=set(), freeze=freeze())
        self.assertEqual(result["gates"]["coverage"]["estimate"], .96)
        self.assertEqual(result["not_met"], ["coverage"])

    def test_report_settings_are_bounded(self):
        rows = [row("a", "malicious", "high")]
        for options in ({"replicates": 0}, {"replicates": True}, {"replicates": evaluate.MAX_REPLICATES + 1},
                        {"prevalences": ()}, {"prevalences": (0.0,)}, {"prevalences": (1.0,)}, {"seed": -1},
                        {"prevalences": (0.01,) * (evaluate.MAX_PREVALENCES + 1)}):
            with self.assertRaises(ValueError, msg=options):
                evaluate.report(rows, **options)

    def test_the_more_conservative_bound_decides_a_gate(self):
        result = self.report(corpus(), feed=set(), freeze=freeze())
        recall = result["cohorts"]["test"]["metrics"]["recall_end_to_end_high"]
        lower = min(recall["wilson95"][0], recall["bootstrap95"][0])
        self.assertEqual(result["gates"]["sensitivity_high"]["estimate"], lower)

    # Unknown truth, exclusions and categories

    def test_unknown_truth_and_exclusions_are_counted_and_kept_out(self):
        rows = [row("a", "malicious", "high"), row("b", "unknown", "high"), row("c", "benign", "", exclusion="inaccessible"),
                row("d", "benign", "high", exclusion="conflict"), row("e", "benign", "none", exclusion="test-marker"),
                row("f", "malicious", "none", exclusion="out-of-scope", category="pua"),
                row("g", "unknown", "none", exclusion="conflict")]
        test = self.report(rows)["cohorts"]["test"]
        self.assertEqual(test["units"], 7)
        self.assertEqual(test["scored"], 1)
        self.assertEqual(test["unknown_truth"], 1)
        self.assertEqual(test["excluded"], {"conflict": 2, "inaccessible": 1, "out-of-scope": 1, "test-marker": 1})
        self.assertEqual(test["metrics"]["precision_high"]["n"], 1)

    def test_refused_rows(self):
        cases = [
            row("a", "malicious", "high", category="adware"),
            row("a", "benign", "none", category="malware"),
            row("a", "benign", "none", finding_category="malware"),
            row("a", "benign", "high", finding_category="trojan"),
            row("a", "benign", "none", cohort="holdout"),
            row("a", "benign", "none", exclusion="duplicate"),
            row("a", "benign", "none", sha256="A" * 64),
            row("a", "benign", "none", first_seen="2026-13-01"),
            row("a", "benign", "none", coverage="partial"),
            row("a", "malicious", "clean"),
            row("", "benign", "none"),
            row("a", "spam", "none", exclusion="conflict"),
            row("a", "unknown", "clean"),
            row("a", "unknown", "none", coverage="partial"),
        ]
        for case in cases:
            with self.assertRaises(ValueError, msg=case):
                self.report([case])
        for rows in ([row("a", "benign", "none"), row("a", "malicious", "high")],
                     [row("a", "benign", "none"), row("a", "benign", "", exclusion="inaccessible")]):
            with self.assertRaises(ValueError):
                self.report(rows)

    def test_categories_are_kept_apart(self):
        rows = [row("m1", "malicious", "high", category="malware", finding_category="malware"),
                row("m2", "malicious", "none", category="malware"),
                row("s1", "malicious", "review", category="surveillance", finding_category="surveillance"),
                row("p1", "malicious", "incomplete", category="pua"),
                row("u1", "malicious", "high", finding_category="malware"),
                row("b1", "benign", "review", finding_category="pua"),
                row("b2", "benign", "review", finding_category="surveillance"),
                row("b3", "benign", "none"), row("b4", "benign", "none"),
                row("p2", "malicious", "high", coverage="partial", category="pua", finding_category="pua"),
                row("b5", "benign", "high", finding_category="malware"),
                row("b6", "benign", "review", coverage="partial", finding_category="pua")]
        test = self.report(rows)["cohorts"]["test"]
        categories = test["categories"]
        self.assertEqual({name: c["units"] for name, c in categories.items()},
                         {"malware": 2, "surveillance": 1, "pua": 2, "unspecified": 1})
        self.assertEqual(categories["malware"]["recall_end_to_end_high"]["value"], .5)
        self.assertEqual(categories["surveillance"]["recall_end_to_end_high"]["value"], 0)
        self.assertEqual(categories["pua"]["coverage"]["value"], 0)
        self.assertEqual(categories["pua"]["recall_end_to_end_high"]["value"], .5)
        self.assertEqual(categories["unspecified"]["recall_end_to_end_high"]["value"], 1)
        review = test["review_by_finding_category"]
        self.assertEqual({name: (r["events"], r["n"]) for name, r in review.items()},
                         {"malware": (0, 5), "surveillance": (1, 5), "pua": (1, 5), "unspecified": (0, 5)})

    # Prevalence and intervals

    def test_prevalence_and_expected_precision_travel_with_the_metrics(self):
        rows = [row("m%d" % i, "malicious", "high" if i < 8 else "none") for i in range(10)]
        rows += [row("b%d" % i, "benign", "high" if i < 1 else "none") for i in range(90)]
        rows += [row("partial", "benign", "high", coverage="partial"), row("gone", "malicious", "", exclusion="inaccessible"),
                 row("unsure", "unknown", "none")]
        test = self.report(rows, prevalences=(0.01,))["cohorts"]["test"]
        self.assertEqual((test["prevalence"]["events"], test["prevalence"]["n"]), (10, 101))
        expected = test["expected_precision"]
        self.assertEqual([e["prevalence"] for e in expected], [0.01])
        self.assertAlmostEqual(expected[0]["value"], (.8 * .01) / (.8 * .01 + (2 / 91) * .99))

    def test_correlated_clusters_widen_the_bootstrap_interval(self):
        def rows(cluster):
            return [row("m%d" % i, "malicious", "high" if (i // 10) % 2 == 0 else "none", cluster=cluster(i))
                    for i in range(200)]
        independent = self.report(rows(lambda i: "u%d" % i))["cohorts"]["test"]
        correlated = self.report(rows(lambda i: "f%d" % (i // 10)))["cohorts"]["test"]
        self.assertEqual(independent["clusters"], 200)
        self.assertEqual(correlated["clusters"], 20)

        def width(cohort):
            low, high = cohort["metrics"]["recall_end_to_end_high"]["bootstrap95"]
            return high - low
        self.assertGreater(width(correlated), 2 * width(independent))
        self.assertEqual(correlated["metrics"]["recall_end_to_end_high"]["value"], .5)

    def test_with_independent_units_the_bootstrap_agrees_with_wilson(self):
        rows = [row("m%d" % i, "malicious", "high" if i % 2 else "none") for i in range(400)]
        recall = self.report(rows, replicates=2000)["cohorts"]["test"]["metrics"]["recall_end_to_end_high"]
        for wilson, drawn in zip(recall["wilson95"], recall["bootstrap95"]):
            self.assertAlmostEqual(wilson, drawn, delta=0.005)

    def test_the_cluster_sums_are_the_metric_counts(self):
        rows = [row("a", "malicious", "high", coverage="partial"), row("b", "malicious", "review"),
                row("c", "malicious", "incomplete"), row("d", "benign", "high"), row("e", "benign", "review"),
                row("f", "benign", "none"), row("g", "benign", "incomplete", coverage="unreadable"),
                row("h", "benign", "high", coverage="partial"), row("i", "benign", "review", coverage="partial")]
        expected = evaluate.evaluate(rows)
        totals = {name: [0, 0] for name in METRICS}
        for r in rows:
            for name, (events, n) in evaluate.contributions(r).items():
                totals[name][0] += events
                totals[name][1] += n
        self.assertEqual(sorted(totals), METRICS)
        for name in METRICS:
            self.assertEqual(tuple(totals[name]), (expected[name]["events"], expected[name]["n"]), name)

    def test_a_report_is_identical_when_run_again(self):
        rows = [row("m%d" % i, "malicious", "high" if i % 3 else "none", cluster="f%d" % (i % 7)) for i in range(60)]
        first = json.dumps(self.report(rows, seed=7), sort_keys=True)
        self.assertEqual(first, json.dumps(self.report(rows, seed=7), sort_keys=True))
        self.assertEqual(self.report(rows, seed=7)["settings"],
                         {"bootstrap_replicates": 200, "bootstrap_seed": 7, "deployment_prevalences": [0.001, 0.01]})

    # Data minimization and the schema

    def test_the_report_names_no_unit(self):
        rows = [row("unit-private-1", "malicious", "high", cluster="family-private", sha256=digest(1),
                    first_seen="2026-07-02"),
                row("unit-private-2", "benign", "none", cohort="dev", sha256=digest(2), first_seen="2026-06-01")]
        text = json.dumps(self.report(rows, feed={digest(2)}, freeze=freeze()))
        for secret in ("unit-private", "family-private", digest(1), digest(2), "2026-07-02", "2026-06-01"):
            self.assertNotIn(secret, text)

    def test_the_schema_closes_every_object(self):
        def walk(node, path):
            if isinstance(node, dict):
                if node.get("type") == "object" or "properties" in node:
                    self.assertIs(node.get("additionalProperties"), False, path)
                    self.assertEqual(sorted(node.get("required", [])), sorted(node.get("properties", {})), path)
                for key, value in node.items():
                    walk(value, path + "/" + key)
            elif isinstance(node, list):
                for i, value in enumerate(node):
                    walk(value, "%s/%d" % (path, i))
        walk(SCHEMA, "#")

    def test_a_report_with_anything_more_fails_the_schema(self):
        result = self.report([row("a", "malicious", "high")])
        result["cohorts"]["test"]["unit_ids"] = ["a"]
        with self.assertRaisesRegex(ValueError, "unit_ids"):
            evaluate.check(result, SCHEMA)
        result = self.report([row("a", "malicious", "high")])
        result["cohorts"]["test"]["metrics"]["coverage"]["n"] = True
        with self.assertRaises(ValueError):
            evaluate.check(result, SCHEMA)
        result = self.report([row("a", "malicious", "high")])
        result["not_met"][0] = "nonsense"
        with self.assertRaises(ValueError):
            evaluate.check(result, SCHEMA)
        result = self.report([row("a", "malicious", "high")])
        del result["gates"]
        with self.assertRaisesRegex(ValueError, "gates"):
            evaluate.check(result, SCHEMA)
        with self.assertRaisesRegex(ValueError, "keyword"):
            evaluate.check(1, {"type": "integer", "format": "int32"})

    def test_the_freeze_manifest_is_strict(self):
        for manifest in (freeze(commit="0" * 39), freeze(apk_sha256="Z" * 64), freeze(rules_revision=0),
                         freeze(cutoff="2026-6-30"), freeze(source_revisions=[]), freeze(extra="x"),
                         freeze(frozen_at="2026-07-01"), freeze(claim=""), freeze(cutoff="2026-02-30"),
                         freeze(frozen_at="2026-07-01T25:00:00Z")):
            with self.assertRaises(ValueError, msg=manifest):
                evaluate.validate_freeze(manifest)
        manifest = freeze()
        del manifest["claim"]
        with self.assertRaises(ValueError):
            evaluate.validate_freeze(manifest)
        self.assertEqual(self.report([row("a", "benign", "none", first_seen="2026-07-01")], freeze=freeze())["freeze"],
                         freeze())

    # Bounded inputs and the command

    def test_inputs_are_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = Path(tmp) / "rows.csv"
            rows.write_text("unit_id,truth,decision\n" + "".join("u%d,benign,none\n" % i for i in range(4)),
                            encoding="utf-8")
            self.assertEqual(len(evaluate.read_rows(rows)), 4)
            limit = evaluate.MAX_ROWS
            evaluate.MAX_ROWS = 3
            try:
                with self.assertRaisesRegex(ValueError, "rows"):
                    evaluate.read_rows(rows)
            finally:
                evaluate.MAX_ROWS = limit
            rows.write_text("unit_id,truth,decision\n%s,benign,none\n" % ("u" * 257), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "long"):
                evaluate.read_rows(rows)
            for text in ("unit_id,truth\na,benign\n", "unit_id,truth,decision,extra\na,benign,none,x\n",
                         "unit_id,truth,decision,truth\na,benign,none,benign\n"):
                rows.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError, msg=text):
                    evaluate.read_rows(rows)
            feed = Path(tmp) / "feed.sha256"
            feed.write_text(digest(1) + "\n" + digest(2) + "\n", encoding="utf-8")
            self.assertEqual(evaluate.read_feed([feed]), ({digest(1), digest(2)}, [evaluate.sha256_file(feed)]))
            for text in ("not-a-digest\n", digest(1).upper() + "\n", digest(1)):
                feed.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError, msg=text):
                    evaluate.read_feed([feed])
            manifest = Path(tmp) / "freeze.json"
            manifest.write_text(json.dumps(freeze()), encoding="utf-8")
            self.assertEqual(evaluate.read_freeze(manifest), freeze())
            manifest.write_text('{"claim": "a", "claim": "b"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "repeats"):
                evaluate.read_freeze(manifest)
            manifest.write_text(" " * (evaluate.MAX_FREEZE_BYTES + 1), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "large"):
                evaluate.read_freeze(manifest)

    def test_the_command_prints_a_checked_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            feed = Path(tmp) / "feed.sha256"
            feed.write_text(digest(1) + "\n" + digest(4) + "\n", encoding="utf-8")
            rows = Path(tmp) / "rows.csv"
            rows.write_text("unit_id,truth,decision,sha256\na,benign,none,%s\nb,malicious,high,%s\n"
                            % (digest(2), digest(3)), encoding="utf-8")
            done = subprocess.run([sys.executable, "-I", str(ROOT / "tools/evaluate.py"), str(rows), "--feed", str(feed),
                                   "--replicates", "50"], capture_output=True, text=True, check=True)
            result = json.loads(done.stdout)
            evaluate.check(result, SCHEMA)
            self.assertEqual(result["inputs"]["rows_sha256"], evaluate.sha256_file(rows))
            self.assertEqual(result["inputs"]["feed"], {"files_sha256": [evaluate.sha256_file(feed)], "digests": 2})
            self.assertEqual(result["not_met"][-1], "freeze")
            refused = subprocess.run([sys.executable, "-I", str(ROOT / "tools/evaluate.py"), str(rows), "--feed",
                                      str(rows)], capture_output=True, text=True)
            self.assertEqual(refused.returncode, 2)
            self.assertNotIn("Traceback", refused.stderr)

    def test_the_command_refuses_a_report_that_fails_the_schema(self):
        produce = evaluate.report

        def leaky(*args, **kwargs):
            result = produce(*args, **kwargs)
            result["cohorts"]["test"]["unit_ids"] = ["synthetic-a"]
            return result
        evaluate.report = leaky
        try:
            with contextlib.redirect_stderr(io.StringIO()) as stderr, contextlib.redirect_stdout(io.StringIO()) as stdout:
                with self.assertRaises(SystemExit) as stopped:
                    evaluate.main([str(ROOT / "fixtures/metrics-example.csv"), "--replicates", "10"])
        finally:
            evaluate.report = produce
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("unit_ids", stderr.getvalue())
        self.assertEqual(stdout.getvalue(), "")

    def test_the_example_still_scores(self):
        done = subprocess.run([sys.executable, "-I", str(ROOT / "tools/evaluate.py"), str(ROOT / "fixtures/metrics-example.csv"),
                               "--replicates", "50"], capture_output=True, text=True, check=True)
        result = json.loads(done.stdout)
        self.assertEqual(result["cohorts"]["test"]["metrics"]["recall_end_to_end_high"]["value"], .5)
        self.assertFalse(result["release_gates_met"])


if __name__ == "__main__":
    unittest.main()
