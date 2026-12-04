package com.zfkirke0109.threatscanner.engine.report;

import java.util.Objects;

/** The indicator data a verdict was checked against. */
public final class DatabaseIdentity {
    public final String source;
    public final String revision;
    public final String sourceDate;
    public final int count;
    public final long generation;

    public DatabaseIdentity(String source, String revision, String sourceDate, int count, long generation) {
        this.source = Objects.requireNonNull(source, "source");
        this.revision = Objects.requireNonNull(revision, "revision");
        this.sourceDate = Objects.requireNonNull(sourceDate, "sourceDate");
        if (count < 0 || generation < 1) throw new IllegalArgumentException("Invalid count or generation");
        this.count = count;
        this.generation = generation;
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof DatabaseIdentity)) return false;
        DatabaseIdentity o = (DatabaseIdentity) other;
        return source.equals(o.source) && revision.equals(o.revision) && sourceDate.equals(o.sourceDate)
            && count == o.count && generation == o.generation;
    }

    @Override public int hashCode() { return Objects.hash(source, revision, sourceDate, count, generation); }

    @Override public String toString() {
        return source + "@" + revision + " (" + sourceDate + ", " + count + " indicators, generation " + generation + ")";
    }
}
