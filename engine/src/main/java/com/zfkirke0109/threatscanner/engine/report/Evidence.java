package com.zfkirke0109.threatscanner.engine.report;

import com.zfkirke0109.threatscanner.engine.policy.Category;
import com.zfkirke0109.threatscanner.engine.policy.Ids;
import com.zfkirke0109.threatscanner.engine.policy.Kind;
import com.zfkirke0109.threatscanner.engine.policy.Review;
import java.util.Objects;

/**
 * One piece of evidence behind a verdict. All fields are data from the source or rule, never instructions. Since
 * schema 3 it carries a rule's explanation, the independent review of its label, and whether that review is what made
 * the verdict high confidence. Only the decision confirms evidence; a reader shows that and never works it out again.
 */
public final class Evidence {
    public static final String EXACT_HASH = "exact-hash";

    public final String source;
    public final String evidenceId;
    public final String strength;
    public final String category;
    /** Plain text from a rule; null for a source's record. */
    public final String explanation;
    /** Null when no reviewer reviewed the label. */
    public final Review review;
    /** The decision's high confidence rests on this evidence and its review. */
    public final boolean confirmed;

    public Evidence(String source, String evidenceId, String strength, String category) {
        this(source, evidenceId, strength, category, null, null, false);
    }

    public Evidence(String source, String evidenceId, String strength, String category, String explanation, Review review,
                    boolean confirmed) {
        this.source = Objects.requireNonNull(source, "source");
        this.evidenceId = Objects.requireNonNull(evidenceId, "evidenceId");
        this.strength = Objects.requireNonNull(strength, "strength");
        this.category = Objects.requireNonNull(category, "category");
        this.explanation = explanation == null ? null : Ids.explanation(explanation);
        if (confirmed && (review == null || !review.promotes || !Kind.of(strength).isSpecific()
                || !Category.of(category).isHarmful())) {
            throw new IllegalArgumentException(
                "Only an exact file or release labelled harmful, with a review that promotes it, is confirmed");
        }
        this.review = review;
        this.confirmed = confirmed;
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof Evidence)) return false;
        Evidence o = (Evidence) other;
        return source.equals(o.source) && evidenceId.equals(o.evidenceId) && strength.equals(o.strength)
            && category.equals(o.category) && Objects.equals(explanation, o.explanation) && Objects.equals(review, o.review)
            && confirmed == o.confirmed;
    }

    @Override public int hashCode() {
        return Objects.hash(source, evidenceId, strength, category, explanation, review, confirmed);
    }

    @Override public String toString() {
        return source + ":" + evidenceId + " [" + strength + ", " + category + (review == null ? "" : ", " + review)
            + (confirmed ? ", confirmed" : "") + "]";
    }
}
