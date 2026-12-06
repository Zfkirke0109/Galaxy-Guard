package com.zfkirke0109.threatscanner.engine.policy;

/**
 * Issue 10.3: what an observation says the subject is. The categories stay distinct in decisions, results and
 * evaluation. The wire names are the {@code category} field of a report's evidence and of a rule.
 */
public enum Category {
    /** The project's harmless QA marker. Excluded from threat metrics. */
    TEST_MARKER("test-marker"),
    /** A release the project vetted as known good: a package with its exact signers and versions, never less. */
    KNOWN_GOOD("known-good"),
    /** Surveillance apps (stalkerware and watchware), or a source that associates the subject with them. */
    SURVEILLANCE("surveillance-associated"),
    /** Potentially unwanted: not shown to be malicious. Never high confidence. */
    PUA("pua"),
    /** Malware that an independent reviewer confirmed. */
    MALWARE("malware");

    public final String wire;

    Category(String wire) { this.wire = wire; }

    /** The category with exactly this wire name. */
    public static Category of(String wire) {
        for (Category category : values()) {
            if (category.wire.equals(wire)) return category;
        }
        throw new IllegalArgumentException("Unknown category");
    }

    /** Whether evidence of this category says the subject may be a threat. */
    public boolean isThreat() { return this == SURVEILLANCE || this == PUA || this == MALWARE; }

    /** Whether this category says the subject is harmful, not merely unwanted. */
    public boolean isHarmful() { return this == SURVEILLANCE || this == MALWARE; }
}
