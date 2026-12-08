# Evaluation dataset card (template)

Fill in one card for each evaluation, before the holdout is scored, and keep it with the report that `tools/evaluate.py` printed. Each section says what a reviewer needs to rebuild the splits, denominators, cutoff and intervals. The definitions and gates are in `docs/Detection_and_Accuracy.md`.

This repository holds no evaluation corpus and makes no accuracy claim. Its tests use synthetic rows only. A real evaluation needs an independent, licensed corpus and a partner, and is the maintainer's decision.

## 1. Claim tested

- The claim, for example "Android APK file detection in the 2026-Q3 evaluation window". It goes into the freeze manifest's `claim`.
- What is out of scope, for example other profiles, archives, or potentially unwanted apps if they are not claimed. Out-of-scope units are rows with `exclusion=out-of-scope`.

## 2. Freeze

Fixed before any holdout response is opened, in a manifest given to `--freeze`:

```json
{
  "claim": "…",
  "commit": "40 lowercase hexadecimal digits: the code commit",
  "apk_sha256": "64 lowercase hexadecimal digits: the APK evaluated",
  "rules_revision": 1,
  "database_generation": 1,
  "source_revisions": ["each upstream source and its revision"],
  "cutoff": "YYYY-MM-DD",
  "frozen_at": "YYYY-MM-DDTHH:MM:SSZ"
}
```

The tool refuses any other key, and a holdout unit first seen on or before the cutoff. Give the frozen generation's digest lists with `--feed`, one file per source, in the format of `seed/echap.sha256`.

## 3. Population and sources

- Who supplied the units, under which license or agreement, and what that allows: aggregate counts only, or verdicts for each unit.
- Benign provenance: for example a signed F-Droid index. A store listing alone does not establish a benign label.
- Malicious provenance and the categories claimed: `malware`, `surveillance` (watchware) and `pua`, kept apart.
- How many units were requested, obtained and found inaccessible (`exclusion=inaccessible`).

## 4. Labels and adjudication

- Who labelled each class, independently of this project's sources.
- How conflicts were adjudicated. Unresolved units are `truth=unknown` or `exclusion=conflict`, and are counted but not scored.
- When ground truth was saved, relative to the responses: before them. Record the truth file's SHA-256 and where it is kept.

## 5. Cohorts, deduplication and clusters

- The development cohort (`cohort=dev`) and the blind test cohort (`cohort=test`), and how units were assigned.
- Deduplication: identical binaries are one row. The tool refuses a digest given twice.
- Clusters (`cluster`): how closely related builds were grouped, by family, signer and provenance. The tool refuses a cluster with units in both cohorts, and draws whole clusters in its bootstrap.
- The chronological holdout: every test unit's `first_seen` is after the cutoff, and every development unit's on or before it.

## 6. Exclusions

The counts the report gives for each cohort, with the reason for each: `conflict`, `inaccessible`, `test-marker` (the project's own self-test marker, which adds no evidence) and `out-of-scope`. Also the count of `truth=unknown`.

## 7. Run

- The command, with its options: `python3 tools/evaluate.py ROWS.csv --feed … --freeze … --replicates 2000 --seed …`.
- The rows' SHA-256, as the report records it. The rows hold unit IDs, digests and clusters; keep them where the corpus license allows, not in this repository.
- The report: it holds counts, denominators, intervals, settings, the gates, the freeze manifest and the SHA-256 of each input, and nothing that names a unit. Run again with the same inputs and seed, it is identical.

## 8. Results and limitations

- Each gate and whether it passed, with its estimate and denominator. A gate without a denominator has not passed. Until every gate passes with a freeze and the feed, the release status stays beta, and its scope says why.
- The test cohort's prevalence, and the expected precision at the deployment prevalences given.
- The slices `known`, `unseen-hash` and `unseen-family`, so that a reader can tell how much of the result comes from digests the feed already held.
- What the corpus does not represent, and every known limitation of the labels, clusters or cutoff.
