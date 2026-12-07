# Detection and accuracy

## What a scan result means

The starter computes SHA-256 over every byte of a selected document, up to 256 MiB. It looks the digest up in an indexed SQLite table. A file can be renamed without changing that digest. Changing its contents produces a different digest. The local app never loads the selected file as code. The seed covers a collection of surveillance-app artifacts. This limits the conclusions the app can draw about other threats.

| Evidence available | Starter or planned result | Evidence shown to the user |
|---|---|---|
| Exact project-owned QA marker | **Self-test** · implemented | Whole-file hash and fixture label. Exclude from threat metrics. |
| Exact hash in the Échap seed | **Review** · implemented | Source, full digest, source revision and date, and the category: surveillance-associated, which alone does not establish malicious use. The source contains surveillance-related observations. |
| Full hash computed with no matching entry | **No known match** · implemented | Completed check type and database revision. |
| Read error, revoked grant, time/size limit or user cancellation | **Incomplete** · implemented for single-document reads | Reason for interruption. Discard any prefix digest. |
| Strong exact evidence with an independently reviewed malicious label and rights to ship it | **High confidence** · implemented for picked files; no reviewed rule ships yet | Evidence ID, scope, review date, category, source lineage and correction channel. The result names each category a reviewer confirmed, and each piece of evidence shows its rule's explanation and its review. The correction channel is planned. |
| Verified package ID plus exact current signer set and applicable version in a vetted rule | **Review** by default · planned | Matched fields, verified signer and any applicable version constraints. Promote only a narrow rule that independently passes the high-confidence policy and accuracy gates. |
| Single certificate, package name, sensitive permissions or an approved manifest rule | **Review / informational** · planned | Show why the signal matters, where it came from, and its limits. |
| Missing split, unsupported member or blocked parser alongside an exact match | **Finding plus partial coverage** · planned | Keep the positive evidence and list every missed unit. Coverage and verdict have independent fields. |

A valid signature authenticates an APK's signing identity. Judge behavior through independent evidence. Require the entire signer set to match for multi-signed APKs. Treat single-signer rotation history as a distinct historical relationship. Bind a historical rule to an explicit rotation policy, package and version range. Compare versions with numeric version codes. Inspect installed app signing information through the platform. Use a verified archive parser for user-supplied APK files. [Android APK signing](https://source.android.com/docs/security/features/apksigning) · [SigningInfo](https://developer.android.com/reference/android/content/pm/SigningInfo)

## Production data model

The starter ships the exact seed schema in `publisher/schema.sql`. The release schema below is a migration contract for issue 05. Introduce each table with a versioned migration and compatibility tests for a previous installed release.

| Logical relation | Indexed keys and critical fields |
|---|---|
| Source and revision | Source ID, immutable upstream revision, digest of input, retrieval time, upstream observation time if known, license, attribution, scope, redistribution approval, independence group. |
| Generation and activation | Monotonically increasing generation, schema, minimum reader version, canonical set digest, source set, review time. Store the active generation in the same local transaction as activation. |
| Artifact evidence | Index on generation + SHA-256, then source and evidence ID. Store classification, first/last seen when known, validity period, reviewer decision and source revision. |
| Package identity | Index on generation + package + digest of canonical signer set. Canonicalize the sorted, unique SHA-256 digests of DER certificates with an unambiguous versioned encoding. Store exact set, platform signature result, optional version bounds and rotation policy. |
| Review rules | Stable ID, rule schema, required fields, supported artifact types, category, bounded predicates and explanation template. Ship only data read by an allowlisted interpreter. The format is `ats-rules-v1` (`rules/README.md`), and its explanation is plain text shown as written. |
| Withdrawals and exceptions | Source + evidence ID, revision, reason, reviewer, time and superseded entry. A local user exception has an explicit hash or package/signer/version scope and optional expiry. |
| Scan evidence | Scan ID, engine/database versions, artifact/member scope, completed checks, reasons skipped, finding ID and strength. History is opt-in. Keep content, file paths and package inventory local. |

Resolve withdrawals before evidence promotion. A hash-specific correction withdraws only the implicated record unless a reviewer explicitly expands it. When sources conflict, mark the disagreement and route to review. A broad allowlist, reused certificate or vendor name cannot erase stronger artifact-specific evidence. Multiple copies of the same upstream observation share an independence group. Use high-confidence labels only for reviewed, in-scope evidence. Future categories include trojans, ransomware, spyware, stalkerware, adware and potentially unwanted apps. Keep a separate evaluation row and user label for each category.

## Test accuracy with an independent denominator

1. Freeze the code commit, APK hash, production rules, database generation, upstream revision set and time cutoff **before** scoring the holdout. Freeze the claim being tested, for example Android APK file detection in the current evaluation window.
2. Build labeled positives using an authorized independent test partner or an appropriately licensed evaluation. Use known-origin benign releases spanning popular apps, accessibility tools, device utilities, security tools, enterprise management and privacy tools. A signed F-Droid index can establish provenance. A store listing alone cannot establish a benign label. Document how adjudicators reviewed conflicts. [F-Droid repository APIs](https://f-droid.org/docs/All_our_APIs/)
3. Use separate development and blind test cohorts. Deduplicate identical binary hashes, group closely related builds by family, signer and provenance, and impose a later chronological holdout. Record overlap with the frozen feed. Report exact-hash coverage, unseen-hash performance and unseen-family performance as separate slices. Preserve a representative recent cohort for the primary estimate. Do not feed test labels back into rules before final scoring.
4. Treat one declared independent artifact or cluster representative as one row. Save ground truth before opening the responses. Count exclusions, ambiguous positives, PUA/watchware, conflicts, inaccessible items and reasons by cohort. Keep unknown truth out of binary metrics and report its count. A user-selected quota, a duplicate from another feed and a test marker cannot add independent evidence.
5. Run the **actual released engine path** on the partner's permitted corpus and receive aggregate counts or lawful per-unit verdicts. Metadata-only lookup checks validate the database layer. An evaluation of parsing, file access, signing and heuristics requires an end-to-end run. Publish the settings, time window, population, sample counts and confidence intervals. [AMTSO standards](https://www.amtso.org/standards/)

| Measure | Definition / proposed beta-to-release gate |
|---|---|
| Precision of high-confidence alerts | TP / (TP + FP). Lower 95% bound ≥ 99% on the declared evaluation mix. Report the positive prevalence and expected precision at plausible deployment prevalences. |
| High-confidence false-positive rate | Completed benign FP / completed independently benign cases. Also compute every benign high-severity alert, including partial scans, divided by all eligible benign cases. Require the larger upper 95% bound to be ≤ 0.1%. Require at least 4,000 distinct completed benign units. Zero false positives in 50 units cannot satisfy this bound. |
| End-to-end sensitivity | High-confidence TP / all independently labeled malicious units. Include “review”, “none” and “incomplete” as misses for this high-confidence claim. Initial goal is a lower 95% bound ≥ 80% on at least 500 in-scope representative units. List the category-specific results even when a gate fails. |
| Scan coverage | Completed / eligible cases. Report it separately for each truth class and artifact type. Initial target ≥ 98% by class, with each numerator and denominator. |
| Review burden | Review alerts / completed benign cases plus per-category review counts. Proposed release budget ≤ 2% on the benign holdout. Investigate signers or rules that cause systematic errors. |
| Freshness and utility | Median and P95 time from an admissible upstream change to verified client availability, withdrawal latency, data age and device success rate on permitted test devices. |

`tools/evaluate.py` accepts `unit_id,truth,decision`. Truth is `benign` or `malicious`. Decisions are `high`, `review`, `none` and `incomplete`. An optional fourth column, `coverage`, accepts `complete`, `partial` or `unreadable`. A partial item may retain a high/review finding. An unresolved partial item uses `incomplete`. All high findings count toward precision even with partial coverage. The tool reports counts, denominators and two-sided Wilson 95% intervals. Empty denominators yield null. The supplied five-row CSV demonstrates arithmetic only. Extend reporting for individual categories and independence groups. For correlated production cohorts, publish cluster-bootstrap intervals and sensitivity analyses in addition to per-unit Wilson intervals. For policy gates use the more conservative applicable estimate. Definitions and recorded holdout prevalences must travel with every headline metric. [NIST proportion intervals](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm)

Each missed gate produces a beta with an explicit scope statement and a technical correction issue. Publish preliminary lists and corpus limitations even when accuracy is poor. An “accurate antivirus” claim needs these independent release results.
