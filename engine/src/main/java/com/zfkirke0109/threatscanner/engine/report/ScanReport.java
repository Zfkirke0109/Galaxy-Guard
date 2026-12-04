package com.zfkirke0109.threatscanner.engine.report;

import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Typed result of one scan. Verdict and coverage are independent fields. An incomplete scan never carries
 * a digest or a verdict, so no prefix digest can be presented as a result.
 */
public final class ScanReport {
    public static final int SCHEMA = 1;
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

    public final Verdict verdict;
    public final Coverage coverage;
    public final Reason reason;
    public final String sha256;
    public final long bytesRead;
    public final DatabaseIdentity database;
    public final List<Evidence> evidence;

    private ScanReport(Verdict verdict, Coverage coverage, Reason reason, String sha256, long bytesRead,
                       DatabaseIdentity database, List<Evidence> evidence) {
        if (bytesRead < 0) throw new IllegalArgumentException("Negative byte count");
        this.verdict = verdict;
        this.coverage = coverage;
        this.reason = reason;
        this.sha256 = sha256;
        this.bytesRead = bytesRead;
        this.database = database;
        this.evidence = List.copyOf(evidence);
    }

    /** A whole-file result. Positive verdicts need evidence; NO_KNOWN_MATCH must have none. */
    public static ScanReport complete(Verdict verdict, String sha256, long bytesRead, DatabaseIdentity database,
                                      List<Evidence> evidence) {
        Objects.requireNonNull(verdict, "verdict");
        Objects.requireNonNull(evidence, "evidence");
        if (verdict == Verdict.NONE) throw new IllegalArgumentException("A complete scan has a verdict");
        if (sha256 == null || !SHA256.matcher(sha256).matches()) {
            throw new IllegalArgumentException("A complete scan has a lowercase SHA-256 digest");
        }
        if (database == null) throw new IllegalArgumentException("A verdict is stamped with the database checked");
        boolean positive = verdict != Verdict.NO_KNOWN_MATCH;
        if (positive == evidence.isEmpty()) {
            throw new IllegalArgumentException(positive ? "Positive verdicts need evidence" : "No match has no evidence");
        }
        return new ScanReport(verdict, Coverage.COMPLETE, null, sha256, bytesRead, database, evidence);
    }

    /** A scan that stopped before a verdict. The database may be unknown, for example after process death. */
    public static ScanReport incomplete(Reason reason, long bytesRead, DatabaseIdentity database) {
        Objects.requireNonNull(reason, "reason");
        return new ScanReport(Verdict.NONE, Coverage.INCOMPLETE, reason, null, bytesRead, database, List.of());
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof ScanReport)) return false;
        ScanReport o = (ScanReport) other;
        return verdict == o.verdict && coverage == o.coverage && reason == o.reason
            && Objects.equals(sha256, o.sha256) && bytesRead == o.bytesRead
            && Objects.equals(database, o.database) && evidence.equals(o.evidence);
    }

    @Override public int hashCode() {
        return Objects.hash(verdict, coverage, reason, sha256, bytesRead, database, evidence);
    }

    @Override public String toString() {
        return "ScanReport{" + verdict + ", " + coverage + (reason == null ? "" : ", " + reason)
            + (sha256 == null ? "" : ", " + sha256) + ", " + bytesRead + " bytes, " + database + ", " + evidence + "}";
    }
}
