package com.zfkirke0109.threatscanner.engine.report;

/** What the completed checks support. Coverage is reported separately. */
public enum Verdict {
    /** The project's harmless QA marker. Excluded from threat metrics. */
    SELF_TEST,
    /** Exact evidence from a listed source that warrants human review. */
    REVIEW,
    /** Reserved for independently reviewed, in-scope evidence that passes the policy gates (issue 10). */
    HIGH_CONFIDENCE,
    /** The whole artifact was hashed and the database has no entry for it. */
    NO_KNOWN_MATCH,
    /** No verdict: the checks did not complete. */
    NONE
}
