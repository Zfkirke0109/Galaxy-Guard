package com.zfkirke0109.threatscanner.engine.policy;

/**
 * How much an observation pins down. An exact file is one artifact; a release is a verified package with its exact
 * current signers and a version range; the rest are single attributes that many apps share. The wire names are the
 * {@code strength} field of a report's evidence; {@code exact-hash} is the one issue 02 already used.
 */
public enum Kind {
    EXACT_FILE("exact-hash", 3),
    RELEASE("release", 2),
    SIGNER("signer", 1),
    PACKAGE_NAME("package-name", 1),
    PERMISSION("permission", 1),
    MANIFEST("manifest", 1);

    public final String strength;
    final int specificity;

    Kind(String strength, int specificity) {
        this.strength = strength;
        this.specificity = specificity;
    }

    /** The kind with exactly this wire name. */
    public static Kind of(String strength) {
        for (Kind kind : values()) {
            if (kind.strength.equals(strength)) return kind;
        }
        throw new IllegalArgumentException("Unknown kind");
    }

    /** Whether this kind names the file or its release: the only kinds that can support high confidence. */
    public boolean isSpecific() { return specificity >= RELEASE.specificity; }
}
