package com.zfkirke0109.threatscanner.engine.policy;

import java.util.Objects;

/** What a decision is about: one whole file and, for an APK whose signature verified, its release. */
public final class Subject {
    public final String sha256;
    /** Null unless the file is an APK whose signature verified. */
    public final Release release;

    private Subject(String sha256, Release release) {
        this.sha256 = Ids.sha256(sha256);
        this.release = release;
    }

    /** A file that is not a verified APK. */
    public static Subject file(String sha256) { return new Subject(sha256, null); }

    /** An APK whose signature verified, with the release it declares. */
    public static Subject apk(String sha256, Release release) {
        return new Subject(sha256, Objects.requireNonNull(release, "release"));
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof Subject)) return false;
        Subject o = (Subject) other;
        return sha256.equals(o.sha256) && Objects.equals(release, o.release);
    }

    @Override public int hashCode() { return Objects.hash(sha256, release); }

    @Override public String toString() { return sha256 + (release == null ? "" : " " + release); }
}
