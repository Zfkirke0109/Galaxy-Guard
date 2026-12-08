"""Score independent, deduplicated labeled observations, audit them for leakage and report against the release gates.

No samples are needed: each row is one independent unit, or one cluster representative, with its label and the decision
the scanner gave it. The row contract, the report and the gates are in docs/Detection_and_Accuracy.md and in
docs/Execution_Plan.md (issue 12). The report holds counts, denominators, intervals and settings, never a unit's ID,
digest, cluster, file name or package, and it is checked against evaluation/results-schema.json before it is printed.
"""
import argparse
import csv
import datetime
import hashlib
import io
import json
import math
import random
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "evaluation" / "results-schema.json"
REPORT_SCHEMA = "ats-evaluation-report-v1"

TRUTHS = {"malicious", "benign"}
DECISIONS = {"high", "review", "none", "incomplete"}
COVERAGE = {"complete", "partial", "unreadable"}
Z = 1.959963984540054

# Issue 12: the columns a row may have, and the values each one takes.
REQUIRED_COLUMNS = ("unit_id", "truth", "decision")
OPTIONAL_COLUMNS = ("coverage", "cohort", "category", "finding_category", "cluster", "sha256", "first_seen", "exclusion")
ROW_TRUTHS = ("benign", "malicious", "unknown")
CATEGORIES = ("malware", "surveillance", "pua")
COHORTS = ("dev", "test")
EXCLUSIONS = ("conflict", "inaccessible", "out-of-scope", "test-marker")
SLICES = ("known", "unseen-hash", "unseen-family")
METRICS = ("coverage", "coverage_benign", "coverage_malicious", "false_alerts_per_eligible_benign", "fpr_completed_high",
           "precision_high", "recall_end_to_end_high", "review_rate_completed_benign")
GATES = ("precision_high", "false_alerts", "sensitivity_high", "coverage", "review_burden")

# Every input is bounded.
MAX_ROWS = 2_000_000
MAX_FIELD = 256
MAX_ROWS_BYTES = 512 * 1024 * 1024
MAX_FEED_FILES = 64
MAX_FEED_DIGESTS = 10_000_000
MAX_FEED_BYTES = 65 * MAX_FEED_DIGESTS
MAX_FREEZE_BYTES = 65536
MAX_REPLICATES = 100_000
MAX_PREVALENCES = 10
DEFAULT_REPLICATES = 2000
DEFAULT_PREVALENCES = (0.001, 0.01)

HEX64 = re.compile(r"[0-9a-f]{64}")
HEX64_BYTES = re.compile(rb"[0-9a-f]{64}")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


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



def scope_of(row):
    """The coverage of a row whose decision is given, as evaluate() reads it."""
    return row.get("coverage") or ("unreadable" if row["decision"] == "incomplete" else "complete")


def contributions(row):
    """What one row of known truth adds to each metric's events and denominator, exactly as evaluate() counts it."""
    truth, decision, scope = row["truth"], row["decision"], scope_of(row)
    benign, malicious = truth == "benign", truth == "malicious"
    high, complete = decision == "high", scope == "complete"
    return {
        "coverage": (int(complete), 1),
        "coverage_benign": (int(benign and complete), int(benign)),
        "coverage_malicious": (int(malicious and complete), int(malicious)),
        "false_alerts_per_eligible_benign": (int(benign and high), int(benign)),
        "fpr_completed_high": (int(benign and complete and high), int(benign and complete)),
        "precision_high": (int(malicious and high), int(high)),
        "recall_end_to_end_high": (int(malicious and high), int(malicious)),
        "review_rate_completed_benign": (int(benign and complete and decision == "review"), int(benign and complete)),
    }


def valid_date(text):
    if not DATE.fullmatch(text):
        return False
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def normalize(rows, feed=None, cutoff=None):
    """Checks every row and the leakage rules, and returns the rows with every column filled in.

    Refused: an unknown column or value, a duplicate unit, a digest given twice, a cluster with rows in both cohorts,
    and, with a cutoff, a row without first_seen or on the wrong side of it. With the feed, every row that is not
    excluded needs its digest.
    """
    clean, units, digests = [], set(), set()
    clusters = {cohort: {} for cohort in COHORTS}
    for number, raw in enumerate(rows, 1):
        where = "row %d" % number
        if not isinstance(raw, dict) or None in raw:
            raise ValueError("%s has more fields than the header" % where)
        unknown = sorted(set(raw) - set(REQUIRED_COLUMNS) - set(OPTIONAL_COLUMNS))
        if unknown:
            raise ValueError("%s has an unknown column: %s" % (where, ", ".join(unknown)))
        r = {}
        for column in REQUIRED_COLUMNS + OPTIONAL_COLUMNS:
            value = raw.get(column)
            value = "" if value is None else value
            if not isinstance(value, str) or len(value) > MAX_FIELD:
                raise ValueError("%s: %s must be text of at most %d characters" % (where, column, MAX_FIELD))
            r[column] = value
        if not r["unit_id"] or r["unit_id"] in units:
            raise ValueError("%s: the unit_id is empty or given twice" % where)
        units.add(r["unit_id"])
        if r["truth"] not in ROW_TRUTHS:
            raise ValueError("%s: truth must be benign, malicious or unknown" % where)
        r["cohort"] = r["cohort"] or "test"
        if r["cohort"] not in COHORTS:
            raise ValueError("%s: cohort must be dev or test" % where)
        if r["exclusion"] and r["exclusion"] not in EXCLUSIONS:
            raise ValueError("%s: exclusion must be one of %s" % (where, ", ".join(EXCLUSIONS)))
        if r["category"] and (r["truth"] != "malicious" or r["category"] not in CATEGORIES):
            raise ValueError("%s: category is malware, surveillance or pua, for a malicious unit only" % where)
        decision, scope = r["decision"], r["coverage"]
        if r["exclusion"] and not decision:
            if scope or r["finding_category"]:
                raise ValueError("%s: an excluded unit without a decision has no coverage or finding_category" % where)
        else:
            if decision not in DECISIONS:
                raise ValueError("%s: decision must be high, review, none or incomplete" % where)
            if scope and scope not in COVERAGE:
                raise ValueError("%s: coverage must be complete, partial or unreadable" % where)
            scope = scope_of(r)
            if ((scope == "unreadable" and decision != "incomplete") or (scope == "complete" and decision == "incomplete")
                    or (scope == "partial" and decision == "none")):
                raise ValueError("%s: invalid combination of decision and coverage" % where)
            r["coverage"] = scope
        if r["finding_category"] and (r["finding_category"] not in CATEGORIES or decision not in ("high", "review")):
            raise ValueError("%s: finding_category is malware, surveillance or pua, for a high or review decision only"
                             % where)
        if r["sha256"]:
            if not HEX64.fullmatch(r["sha256"]):
                raise ValueError("%s: sha256 must be 64 lowercase hexadecimal digits" % where)
            if r["sha256"] in digests:
                raise ValueError("%s: its digest is given twice; identical binaries must be one row" % where)
            digests.add(r["sha256"])
        if r["first_seen"] and not valid_date(r["first_seen"]):
            raise ValueError("%s: first_seen must be a date, YYYY-MM-DD" % where)
        r["cluster"] = r["cluster"] or r["unit_id"]
        if not r["exclusion"]:
            if feed is not None and not r["sha256"]:
                raise ValueError("%s has no sha256, which the leakage audit against the feed needs" % where)
            if cutoff is not None:
                if not r["first_seen"]:
                    raise ValueError("%s has no first_seen, which the cutoff needs" % where)
                if r["cohort"] == "dev" and r["first_seen"] > cutoff:
                    raise ValueError("%s: a dev unit first seen after the cutoff" % where)
                if r["cohort"] == "test" and r["first_seen"] <= cutoff:
                    raise ValueError("%s: a test unit first seen on or before the cutoff" % where)
            clusters[r["cohort"]].setdefault(r["cluster"], number)
        clean.append(r)
    shared = set(clusters["dev"]) & set(clusters["test"])
    if shared:
        first = min(clusters["test"][c] for c in shared)
        raise ValueError("%d cluster(s) have units in both cohorts, the first at row %d; a cluster must stay in one cohort"
                         % (len(shared), first))
    return clean


def plain(row):
    return {"unit_id": row["unit_id"], "truth": row["truth"], "decision": row["decision"], "coverage": row["coverage"]}


def quantile(values, q):
    """The q-quantile of sorted values, interpolated between order statistics."""
    h = (len(values) - 1) * q
    low = math.floor(h)
    high = min(low + 1, len(values) - 1)
    return min(1.0, max(0.0, values[low] + (values[high] - values[low]) * (h - low)))


def bootstrap(scored, replicates, rng):
    """A percentile interval for each metric from clusters drawn with replacement, and how many draws had no denominator."""
    sums = {}
    for row in scored:
        cluster = sums.setdefault(row["cluster"], {name: [0, 0] for name in METRICS})
        for name, (events, n) in contributions(row).items():
            cluster[name][0] += events
            cluster[name][1] += n
    order = sorted(sums)
    events = {name: [sums[c][name][0] for c in order] for name in METRICS}
    totals = {name: [sums[c][name][1] for c in order] for name in METRICS}
    values = {name: [] for name in METRICS}
    undefined = {name: 0 for name in METRICS}
    population = range(len(order))
    for _ in range(replicates):
        draw = rng.choices(population, k=len(order)) if order else []
        for name in METRICS:
            n = sum(map(totals[name].__getitem__, draw))
            if n == 0:
                undefined[name] += 1
            else:
                values[name].append(sum(map(events[name].__getitem__, draw)) / n)
    result = {}
    for name in METRICS:
        drawn = sorted(values[name])
        result[name] = ([quantile(drawn, .025), quantile(drawn, .975)] if drawn else None, undefined[name])
    return result


def summarize(rows, name, feed, replicates, seed, prevalences):
    """One cohort: its counts, metrics with Wilson and cluster bootstrap intervals, categories and, for test, slices."""
    if not rows:
        return None
    scored = [r for r in rows if not r["exclusion"] and r["truth"] != "unknown"]
    base = evaluate([plain(r) for r in scored])
    drawn = bootstrap(scored, replicates, random.Random("%d/%s" % (seed, name)))
    metrics = {}
    for metric in METRICS:
        interval, undefined = drawn[metric]
        metrics[metric] = {**base[metric], "bootstrap95": interval, "bootstrap_undefined": undefined}
    malicious = [r for r in scored if r["truth"] == "malicious"]
    categories = {}
    for category in CATEGORIES + ("unspecified",):
        members = [r for r in malicious if (r["category"] or "unspecified") == category]
        categories[category] = {
            "units": len(members),
            "recall_end_to_end_high": rate(sum(r["decision"] == "high" for r in members), len(members)),
            "coverage": rate(sum(r["coverage"] == "complete" for r in members), len(members)),
        }
    completed_benign = [r for r in scored if r["truth"] == "benign" and r["coverage"] == "complete"]
    review = {category: rate(sum(r["decision"] == "review" and (r["finding_category"] or "unspecified") == category
                                 for r in completed_benign), len(completed_benign))
              for category in CATEGORIES + ("unspecified",)}
    sensitivity = metrics["recall_end_to_end_high"]["value"]
    false_alerts = metrics["false_alerts_per_eligible_benign"]["value"]
    expected = []
    for prevalence in prevalences:
        value = None
        if sensitivity is not None and false_alerts is not None:
            denominator = sensitivity * prevalence + false_alerts * (1 - prevalence)
            value = sensitivity * prevalence / denominator if denominator else None
        expected.append({"prevalence": prevalence, "value": value})
    slices = None
    if name == "test" and feed is not None:
        known_clusters = {r["cluster"] for r in rows if not r["exclusion"] and r["sha256"] in feed}
        slices = {}
        for part in SLICES:
            members = [r for r in scored if slice_of(r, feed, known_clusters) == part]
            result = evaluate([plain(r) for r in members])
            slices[part] = {"units": len(members), "metrics": {metric: result[metric] for metric in METRICS}}
    return {
        "units": len(rows),
        "scored": len(scored),
        "clusters": len({r["cluster"] for r in scored}),
        "unknown_truth": sum(1 for r in rows if not r["exclusion"] and r["truth"] == "unknown"),
        "excluded": {reason: sum(r["exclusion"] == reason for r in rows) for reason in EXCLUSIONS},
        "prevalence": rate(len(malicious), len(scored)),
        "counts": base["counts"],
        "coverage_counts": base["coverage_counts"],
        "metrics": metrics,
        "categories": categories,
        "review_by_finding_category": review,
        "expected_precision": expected,
        "slices": slices,
    }


def slice_of(row, feed, known_clusters):
    if row["sha256"] in feed:
        return "known"
    return "unseen-hash" if row["cluster"] in known_clusters else "unseen-family"


def lower(metric):
    bounds = [b[0] for b in (metric["wilson95"], metric["bootstrap95"]) if b]
    return min(bounds) if bounds else None


def upper(metric):
    bounds = [b[1] for b in (metric["wilson95"], metric["bootstrap95"]) if b]
    return max(bounds) if bounds else None


def gate(measure, direction, threshold, estimate, units, minimum_units=None):
    passed = estimate is not None and (estimate >= threshold if direction == "at_least" else estimate <= threshold)
    passed = passed and (minimum_units is None or units >= minimum_units)
    return {"measure": measure, "direction": direction, "threshold": threshold, "estimate": estimate, "units": units,
            "minimum_units": minimum_units, "passed": passed}


def gates(test):
    """The declared gates on the test cohort. Each uses the more conservative of the Wilson and bootstrap bounds."""
    empty = {"n": 0, "events": 0, "value": None, "wilson95": None, "bootstrap95": None, "bootstrap_undefined": 0}
    m = test["metrics"] if test else {name: empty for name in METRICS}
    precision, recall = m["precision_high"], m["recall_end_to_end_high"]
    completed, eligible = m["fpr_completed_high"], m["false_alerts_per_eligible_benign"]
    uppers = [u for u in (upper(completed), upper(eligible)) if u is not None]
    benign, malicious = m["coverage_benign"]["value"], m["coverage_malicious"]["value"]
    review = m["review_rate_completed_benign"]
    return {
        "precision_high": gate("lower 95% bound of the precision of high alerts", "at_least", 0.99, lower(precision),
                               precision["n"]),
        "false_alerts": gate("larger upper 95% bound of the two false-alert rates of high alerts on benign units",
                             "at_most", 0.001, max(uppers) if uppers else None, completed["n"], 4000),
        "sensitivity_high": gate("lower 95% bound of the end-to-end sensitivity of high alerts", "at_least", 0.80,
                                 lower(recall), recall["n"], 500),
        "coverage": gate("lower of the coverage of benign and of malicious units", "at_least", 0.98,
                         min(benign, malicious) if benign is not None and malicious is not None else None,
                         m["coverage"]["n"]),
        "review_burden": gate("review alerts per completed benign unit", "at_most", 0.02, review["value"], review["n"]),
    }


def report(rows, feed=None, freeze=None, replicates=DEFAULT_REPLICATES, seed=0, prevalences=DEFAULT_PREVALENCES,
           rows_sha256=None, feed_files_sha256=None):
    """The full report: the leakage audit first, then each cohort, then the gates on the test cohort."""
    if isinstance(replicates, bool) or not isinstance(replicates, int) or not 1 <= replicates <= MAX_REPLICATES:
        raise ValueError("replicates must be from 1 to %d" % MAX_REPLICATES)
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed < 2 ** 63:
        raise ValueError("the seed must be a non-negative integer")
    prevalences = [float(p) for p in prevalences]
    if not 1 <= len(prevalences) <= MAX_PREVALENCES or not all(0 < p < 1 for p in prevalences):
        raise ValueError("give 1 to %d deployment prevalences, each above 0 and below 1" % MAX_PREVALENCES)
    if freeze is not None:
        validate_freeze(freeze)
    cutoff = freeze["cutoff"] if freeze is not None else None
    clean = normalize(rows, feed, cutoff)
    cohorts = {name: summarize([r for r in clean if r["cohort"] == name], name, feed, replicates, seed, prevalences)
               for name in COHORTS}
    overlap = None
    if feed is not None:
        overlap = {truth: sum(1 for r in clean if r["cohort"] == "test" and not r["exclusion"] and r["truth"] == truth
                              and r["sha256"] in feed) for truth in ROW_TRUTHS}
    checked = gates(cohorts["test"])
    not_met = [name for name in GATES if not checked[name]["passed"]]
    not_met += ["feed"] if feed is None else []
    not_met += ["freeze"] if freeze is None else []
    return {
        "schema": REPORT_SCHEMA,
        "inputs": {"rows_sha256": rows_sha256,
                   "feed": None if feed is None else {"files_sha256": list(feed_files_sha256 or []), "digests": len(feed)}},
        "freeze": json.loads(json.dumps(freeze)) if freeze is not None else None,
        "settings": {"bootstrap_replicates": replicates, "bootstrap_seed": seed, "deployment_prevalences": prevalences},
        "leakage": {"cutoff": cutoff, "feed_overlap": overlap},
        "cohorts": cohorts,
        "gates": checked,
        "release_gates_met": not not_met,
        "not_met": not_met,
    }


# A small JSON Schema reader: only the keywords that evaluation/results-schema.json uses. Any other keyword is refused,
# so that no constraint in the schema can be skipped silently.
KEYWORDS = {"$schema", "$id", "title", "description", "$defs", "$ref", "anyOf", "type", "enum", "const", "minimum",
            "maximum", "minLength", "maxLength", "pattern", "minItems", "maxItems", "items", "properties", "required",
            "additionalProperties"}
TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def same(a, b):
    return type(a) is type(b) and a == b


def check(value, schema):
    """Raises ValueError, naming the place, unless value matches the schema."""
    _check(value, schema, schema, "report")


def _check(value, node, root, path):
    unknown = set(node) - KEYWORDS
    if unknown:
        raise ValueError("the schema uses an unsupported keyword at %s: %s" % (path, ", ".join(sorted(unknown))))
    if "$ref" in node:
        target = node["$ref"]
        if not target.startswith("#/$defs/") or target[8:] not in root.get("$defs", {}):
            raise ValueError("the schema has an unresolved reference at %s" % path)
        _check(value, root["$defs"][target[8:]], root, path)
    if "anyOf" in node:
        errors = []
        for option in node["anyOf"]:
            try:
                _check(value, option, root, path)
                break
            except ValueError as error:
                errors.append(str(error))
        else:
            raise ValueError("%s matches no allowed form (%s)" % (path, "; ".join(errors)))
    if "type" in node:
        kinds = node["type"] if isinstance(node["type"], list) else [node["type"]]
        if not any(TYPES[kind](value) for kind in kinds):
            raise ValueError("%s must be %s" % (path, " or ".join(kinds)))
    if "const" in node and not same(value, node["const"]):
        raise ValueError("%s must be %r" % (path, node["const"]))
    if "enum" in node and not any(same(value, option) for option in node["enum"]):
        raise ValueError("%s is not an allowed value" % path)
    if TYPES["number"](value):
        if "minimum" in node and value < node["minimum"]:
            raise ValueError("%s is below %s" % (path, node["minimum"]))
        if "maximum" in node and value > node["maximum"]:
            raise ValueError("%s is above %s" % (path, node["maximum"]))
    if isinstance(value, str):
        if len(value) < node.get("minLength", 0) or len(value) > node.get("maxLength", len(value)):
            raise ValueError("%s has the wrong length" % path)
        if "pattern" in node and not re.search(node["pattern"], value):
            raise ValueError("%s does not have the required form" % path)
    if isinstance(value, list):
        if len(value) < node.get("minItems", 0) or len(value) > node.get("maxItems", len(value)):
            raise ValueError("%s has the wrong number of items" % path)
        if "items" in node:
            for i, item in enumerate(value):
                _check(item, node["items"], root, "%s[%d]" % (path, i))
    if isinstance(value, dict):
        for key in node.get("required", []):
            if key not in value:
                raise ValueError("%s is missing %s" % (path, key))
        properties = node.get("properties", {})
        for key, item in value.items():
            if key in properties:
                _check(item, properties[key], root, "%s/%s" % (path, key))
            elif node.get("additionalProperties", True) is False:
                raise ValueError("%s has an unexpected key %s" % (path, key))


_SCHEMA = None


def load_schema():
    global _SCHEMA
    if _SCHEMA is None:
        _SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return _SCHEMA


def validate_freeze(manifest):
    """The freeze manifest: the claim, commit, APK, rules, data and cutoff fixed before the holdout was scored."""
    schema = load_schema()
    _check(manifest, schema["$defs"]["freeze"], schema, "freeze")
    if not valid_date(manifest["cutoff"]):
        raise ValueError("freeze/cutoff is not a date")
    try:
        datetime.datetime.strptime(manifest["frozen_at"], "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ValueError("freeze/frozen_at is not a time") from None


def read_bounded(path, limit, what):
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("the %s file is too large: more than %d bytes" % (what, limit))
    return data


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _read_rows(path):
    data = read_bounded(path, MAX_ROWS_BYTES, "rows")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("the rows are not UTF-8") from None
    try:
        reader = csv.reader(io.StringIO(text, newline=""))
        header = next(reader, None)
        if not header:
            raise ValueError("the rows have no header")
        missing = [c for c in REQUIRED_COLUMNS if c not in header]
        unknown = [c for c in header if c not in REQUIRED_COLUMNS + OPTIONAL_COLUMNS]
        if missing or unknown or len(set(header)) != len(header):
            raise ValueError("the header needs unit_id,truth,decision, and may add each of %s once"
                             % ",".join(OPTIONAL_COLUMNS))
        rows = []
        for record in reader:
            if not record:
                continue
            number = len(rows) + 1
            if len(rows) >= MAX_ROWS:
                raise ValueError("more than %d rows" % MAX_ROWS)
            if len(record) != len(header):
                raise ValueError("row %d has %d fields, not %d" % (number, len(record), len(header)))
            if any(len(field) > MAX_FIELD for field in record):
                raise ValueError("row %d has a field longer than %d characters" % (number, MAX_FIELD))
            rows.append(dict(zip(header, record)))
    except csv.Error as error:
        raise ValueError("the rows are not valid CSV: %s" % error) from None
    return rows, hashlib.sha256(data).hexdigest()


def read_rows(path):
    """The rows of a CSV file, bounded in size, row count and field length."""
    return _read_rows(path)[0]


def read_feed(paths):
    """The frozen feed's digest lists, one lowercase SHA-256 per line, and the SHA-256 of each file."""
    if len(paths) > MAX_FEED_FILES:
        raise ValueError("more than %d feed files" % MAX_FEED_FILES)
    digests, files = set(), []
    for path in paths:
        data = read_bounded(path, MAX_FEED_BYTES, "feed")
        files.append(hashlib.sha256(data).hexdigest())
        if data and not data.endswith(b"\n"):
            raise ValueError("the feed file %s does not end with a newline" % Path(path).name)
        for number, line in enumerate(data.split(b"\n")[:-1], 1):
            if not HEX64_BYTES.fullmatch(line):
                raise ValueError("line %d of the feed file %s is not a lowercase SHA-256 digest" % (number, Path(path).name))
            digests.add(line.decode("ascii"))
        if len(digests) > MAX_FEED_DIGESTS:
            raise ValueError("more than %d feed digests" % MAX_FEED_DIGESTS)
    return digests, files


def read_freeze(path):
    """The freeze manifest, a JSON object of at most MAX_FREEZE_BYTES with no repeated key."""
    data = read_bounded(path, MAX_FREEZE_BYTES, "freeze manifest")

    def unique(pairs):
        keys = [key for key, _ in pairs]
        if len(set(keys)) != len(keys):
            raise ValueError("the freeze manifest repeats a key")
        return dict(pairs)
    try:
        manifest = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("the freeze manifest is not JSON") from None
    validate_freeze(manifest)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv", type=Path, help="rows: unit_id,truth,decision, and optionally " + ",".join(OPTIONAL_COLUMNS)
                        + ". See docs/Detection_and_Accuracy.md")
    parser.add_argument("--feed", type=Path, action="append",
                        help="a digest list of the frozen feed, one SHA-256 per line; repeat for each list")
    parser.add_argument("--freeze", type=Path, help="the freeze manifest (JSON); its cutoff is checked")
    parser.add_argument("--replicates", type=int, default=DEFAULT_REPLICATES, help="cluster bootstrap replicates")
    parser.add_argument("--seed", type=int, default=0, help="the bootstrap's seed, recorded in the report")
    parser.add_argument("--prevalence", type=float, action="append",
                        help="a deployment prevalence for the expected precision; repeat for more (default 0.001, 0.01)")
    args = parser.parse_args(argv)
    try:
        rows, rows_sha256 = _read_rows(args.csv)
        feed, files = read_feed(args.feed) if args.feed else (None, None)
        freeze = read_freeze(args.freeze) if args.freeze else None
        result = report(rows, feed=feed, freeze=freeze, replicates=args.replicates, seed=args.seed,
                        prevalences=tuple(args.prevalence) if args.prevalence else DEFAULT_PREVALENCES,
                        rows_sha256=rows_sha256, feed_files_sha256=files)
        check(result, load_schema())
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
