"""Score independent, deduplicated labeled observations. No samples are needed."""
import argparse
import csv
import json
import math
from pathlib import Path

TRUTHS = {"malicious", "benign"}
DECISIONS = {"high", "review", "none", "incomplete"}
COVERAGE = {"complete", "partial", "unreadable"}
Z = 1.959963984540054


def rate(numerator, denominator):
    if denominator == 0:
        return {"n": 0, "events": numerator, "value": None, "wilson95": None}
    p = numerator / denominator
    c = 1 + Z**2 / denominator
    center = (p + Z**2 / (2 * denominator)) / c
    margin = Z * math.sqrt(p * (1 - p) / denominator + Z**2 / (4 * denominator**2)) / c
    return {"n": denominator, "events": numerator, "value": p,
            "wilson95": [max(0, center - margin), min(1, center + margin)]}


def evaluate(rows):
    counts = {t: {d: 0 for d in sorted(DECISIONS)} for t in sorted(TRUTHS)}
    coverage = {t: {s: 0 for s in sorted(COVERAGE)} for t in sorted(TRUTHS)}
    complete_decisions = {t: {d: 0 for d in sorted(DECISIONS)} for t in sorted(TRUTHS)}
    units = set()
    for row in rows:
        unit, truth, decision = (row[k] for k in ("unit_id", "truth", "decision"))
        if None in row or not unit or unit in units or truth not in TRUTHS or decision not in DECISIONS:
            raise ValueError("Invalid or duplicate unit, truth or decision")
        scope = row.get("coverage", "unreadable" if decision == "incomplete" else "complete")
        if (scope not in COVERAGE or (scope == "unreadable" and decision != "incomplete")
                or (scope == "complete" and decision == "incomplete")
                or (scope == "partial" and decision == "none")):
            raise ValueError("Invalid combination of decision and coverage")
        units.add(unit)
        counts[truth][decision] += 1
        coverage[truth][scope] += 1
        if scope == "complete":
            complete_decisions[truth][decision] += 1
    pos, neg = counts["malicious"], counts["benign"]
    total, positives, negatives = len(units), sum(pos.values()), sum(neg.values())
    completed_benign = coverage["benign"]["complete"]
    completed_malicious = coverage["malicious"]["complete"]
    complete = completed_benign + completed_malicious
    return {"counts": counts, "coverage_counts": coverage,
            "precision_high": rate(pos["high"], pos["high"] + neg["high"]),
            "recall_end_to_end_high": rate(pos["high"], positives),
            "fpr_completed_high": rate(complete_decisions["benign"]["high"], completed_benign),
            "false_alerts_per_eligible_benign": rate(neg["high"], negatives),
            "review_rate_completed_benign": rate(complete_decisions["benign"]["review"], completed_benign),
            "coverage": rate(complete, total),
            "coverage_benign": rate(completed_benign, negatives),
            "coverage_malicious": rate(completed_malicious, positives)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, help="CSV with unit_id,truth,decision and optional coverage. See docs/Detection_and_Accuracy.md")
    args = parser.parse_args()
    with args.csv.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        base = ["unit_id", "truth", "decision"]
        if reader.fieldnames not in (base, [*base, "coverage"]):
            parser.error("Expected unit_id,truth,decision and optional coverage column")
        result = evaluate(reader)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
