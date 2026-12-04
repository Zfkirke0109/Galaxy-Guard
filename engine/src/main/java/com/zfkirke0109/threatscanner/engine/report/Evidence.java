package com.zfkirke0109.threatscanner.engine.report;

import java.util.Objects;

/** One piece of evidence behind a verdict. All fields are data from the source, never instructions. */
public final class Evidence {
    public static final String EXACT_HASH = "exact-hash";

    public final String source;
    public final String evidenceId;
    public final String strength;
    public final String category;

    public Evidence(String source, String evidenceId, String strength, String category) {
        this.source = Objects.requireNonNull(source, "source");
        this.evidenceId = Objects.requireNonNull(evidenceId, "evidenceId");
        this.strength = Objects.requireNonNull(strength, "strength");
        this.category = Objects.requireNonNull(category, "category");
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof Evidence)) return false;
        Evidence o = (Evidence) other;
        return source.equals(o.source) && evidenceId.equals(o.evidenceId) && strength.equals(o.strength)
            && category.equals(o.category);
    }

    @Override public int hashCode() { return Objects.hash(source, evidenceId, strength, category); }

    @Override public String toString() { return source + ":" + evidenceId + " [" + strength + ", " + category + "]"; }
}
