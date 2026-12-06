package com.zfkirke0109.threatscanner.engine.policy;

import java.util.Objects;

/** A correction: one source's record, by evidence ID, no longer counts. Another source's record for the same file stays. */
public final class Withdrawal {
    public final String source;
    public final String evidenceId;

    public Withdrawal(String source, String evidenceId) {
        this.source = Ids.name(source, "source");
        this.evidenceId = Ids.evidenceId(evidenceId);
    }

    boolean withdraws(Observation observation) {
        return source.equals(observation.source) && evidenceId.equals(observation.evidenceId);
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof Withdrawal)) return false;
        Withdrawal o = (Withdrawal) other;
        return source.equals(o.source) && evidenceId.equals(o.evidenceId);
    }

    @Override public int hashCode() { return Objects.hash(source, evidenceId); }

    @Override public String toString() { return "withdrawn " + source + ":" + evidenceId; }
}
