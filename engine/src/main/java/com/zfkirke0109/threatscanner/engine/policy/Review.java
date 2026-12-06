package com.zfkirke0109.threatscanner.engine.policy;

import java.util.Objects;

/**
 * A reviewer's record for one observation: who reviewed its label, in which independence group, and on what date.
 * {@link #promotes} means the reviewer found the label in scope, the evidence redistributable, and the observation fit
 * for high confidence. It counts only for an exact file or a release, and only from outside the observation's own
 * independence group.
 */
public final class Review {
    public final String reviewer;
    public final String independenceGroup;
    public final String date;
    public final boolean promotes;

    public Review(String reviewer, String independenceGroup, String date, boolean promotes) {
        this.reviewer = Ids.name(reviewer, "reviewer");
        this.independenceGroup = Ids.name(independenceGroup, "independence group");
        this.date = Ids.date(date);
        this.promotes = promotes;
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof Review)) return false;
        Review o = (Review) other;
        return reviewer.equals(o.reviewer) && independenceGroup.equals(o.independenceGroup) && date.equals(o.date)
            && promotes == o.promotes;
    }

    @Override public int hashCode() { return Objects.hash(reviewer, independenceGroup, date, promotes); }

    @Override public String toString() {
        return "review by " + reviewer + " (" + independenceGroup + ") on " + date + (promotes ? ", promotes" : "");
    }
}
