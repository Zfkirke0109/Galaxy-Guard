package com.zfkirke0109.threatscanner.engine.policy;

import com.zfkirke0109.threatscanner.engine.report.Evidence;
import java.util.Objects;

/**
 * One piece of evidence that matched the subject: a source's record or a rule. Every field is data from the source or
 * rule, checked here and never interpreted. A known-good observation is always a release, never a file, a name or a
 * certificate alone, and the test marker is always an exact file.
 */
public final class Observation {
    public final Kind kind;
    public final Category category;
    public final String source;
    public final String evidenceId;
    public final String independenceGroup;
    /** Null when no independent reviewer has reviewed the label. */
    public final Review review;
    /** A rule's plain-text explanation for the reader; null for a source's record. Data, shown as written. */
    public final String explanation;

    public Observation(Kind kind, Category category, String source, String evidenceId, String independenceGroup,
                       Review review) {
        this(kind, category, source, evidenceId, independenceGroup, review, null);
    }

    public Observation(Kind kind, Category category, String source, String evidenceId, String independenceGroup,
                       Review review, String explanation) {
        this.kind = Objects.requireNonNull(kind, "kind");
        this.category = Objects.requireNonNull(category, "category");
        if (category == Category.KNOWN_GOOD && kind != Kind.RELEASE) {
            throw new IllegalArgumentException("Only a release can be known good");
        }
        if (category == Category.TEST_MARKER && kind != Kind.EXACT_FILE) {
            throw new IllegalArgumentException("The test marker is an exact file");
        }
        this.source = Ids.name(source, "source");
        this.evidenceId = Ids.evidenceId(evidenceId);
        this.independenceGroup = Ids.name(independenceGroup, "independence group");
        this.review = review;
        this.explanation = explanation == null ? null : Ids.explanation(explanation);
    }

    /** This observation as a report's evidence, not confirmed. */
    public Evidence toEvidence() { return toEvidence(false); }

    /** This observation as a report's evidence; confirmed when its review made the verdict high confidence. */
    public Evidence toEvidence(boolean confirmed) {
        return new Evidence(source, evidenceId, kind.strength, category.wire, explanation, review, confirmed);
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof Observation)) return false;
        Observation o = (Observation) other;
        return kind == o.kind && category == o.category && source.equals(o.source) && evidenceId.equals(o.evidenceId)
            && independenceGroup.equals(o.independenceGroup) && Objects.equals(review, o.review)
            && Objects.equals(explanation, o.explanation);
    }

    @Override public int hashCode() {
        return Objects.hash(kind, category, source, evidenceId, independenceGroup, review, explanation);
    }

    @Override public String toString() {
        return source + ":" + evidenceId + " [" + kind.strength + ", " + category.wire + ", " + independenceGroup
            + (review == null ? "" : ", " + review) + "]";
    }
}
