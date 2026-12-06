package com.zfkirke0109.threatscanner.engine.policy;

import com.zfkirke0109.threatscanner.engine.report.Evidence;
import com.zfkirke0109.threatscanner.engine.report.Verdict;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * The outcome of {@link EvidencePolicy}: a verdict, the evidence behind it in a stable order (threat evidence first,
 * strongest first, then any known-good release or test marker it disagrees with), the evidence a known-good release set
 * aside, and what else the reader should know.
 */
public final class Decision {
    public enum Flag {
        /** A source withdrew a record that matched. */
        WITHDRAWN,
        /** Sources disagree: the verdict is a review, and both sides are evidence. */
        DISAGREEMENT,
        /** A known-good release set aside weaker evidence, which {@link #setAside} keeps. */
        SET_ASIDE,
        /** An exception of the user's covers the evidence. The verdict and the evidence are unchanged. */
        EXCEPTED,
    }

    public final Verdict verdict;
    public final List<Observation> evidence;
    public final List<Observation> setAside;
    public final Set<Flag> flags;

    Decision(Verdict verdict, List<Observation> evidence, List<Observation> setAside, Set<Flag> flags) {
        this.verdict = Objects.requireNonNull(verdict, "verdict");
        if (verdict == Verdict.NONE) throw new IllegalArgumentException("A decision has a verdict");
        if ((verdict == Verdict.NO_KNOWN_MATCH) != evidence.isEmpty()) {
            throw new IllegalArgumentException("Only no known match is without evidence");
        }
        this.evidence = List.copyOf(evidence);
        this.setAside = List.copyOf(setAside);
        this.flags = Collections.unmodifiableSet(flags.isEmpty() ? EnumSet.noneOf(Flag.class) : EnumSet.copyOf(flags));
    }

    /** The evidence as a report carries it. */
    public List<Evidence> reportEvidence() {
        List<Evidence> report = new ArrayList<>();
        for (Observation observation : evidence) report.add(observation.toEvidence());
        return report;
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof Decision)) return false;
        Decision o = (Decision) other;
        return verdict == o.verdict && evidence.equals(o.evidence) && setAside.equals(o.setAside) && flags.equals(o.flags);
    }

    @Override public int hashCode() { return Objects.hash(verdict, evidence, setAside, flags); }

    @Override public String toString() {
        return "Decision{" + verdict + ", " + evidence + (setAside.isEmpty() ? "" : ", set aside " + setAside)
            + (flags.isEmpty() ? "" : ", " + flags) + "}";
    }
}
