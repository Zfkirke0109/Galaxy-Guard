package com.zfkirke0109.threatscanner.engine.policy;

import java.util.Objects;

/**
 * The user's own exception for one exact file or for a range of releases, optionally until a time. It marks a decision
 * whose evidence it covers and changes nothing else: the verdict and the evidence stay visible. A release exception
 * never covers an exact-file record, which is about one artifact rather than a release.
 */
public final class LocalException {
    /** The excepted file, or null for a release exception. */
    public final String sha256;
    /** The excepted releases, or null for a file exception. */
    public final ReleaseScope release;
    /** When the exception ends, in milliseconds since the epoch, exclusive; null for no end. */
    public final Long until;

    private LocalException(String sha256, ReleaseScope release, Long until) {
        this.sha256 = sha256;
        this.release = release;
        this.until = until;
    }

    public static LocalException exactFile(String sha256, Long until) {
        return new LocalException(Ids.sha256(sha256), null, until);
    }

    public static LocalException release(ReleaseScope release, Long until) {
        return new LocalException(null, Objects.requireNonNull(release, "release"), until);
    }

    /** Whether this exception is in force at {@code now} for this subject. */
    boolean appliesTo(Subject subject, long now) {
        if (until != null && now >= until) return false;
        return sha256 != null ? sha256.equals(subject.sha256) : release.matches(subject.release);
    }

    /** Whether this exception, once it applies, covers the observation. */
    boolean covers(Observation observation) {
        return sha256 != null || observation.kind != Kind.EXACT_FILE;
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof LocalException)) return false;
        LocalException o = (LocalException) other;
        return Objects.equals(sha256, o.sha256) && Objects.equals(release, o.release) && Objects.equals(until, o.until);
    }

    @Override public int hashCode() { return Objects.hash(sha256, release, until); }

    @Override public String toString() {
        return "exception for " + (sha256 != null ? sha256 : release) + (until == null ? "" : " until " + until);
    }
}
