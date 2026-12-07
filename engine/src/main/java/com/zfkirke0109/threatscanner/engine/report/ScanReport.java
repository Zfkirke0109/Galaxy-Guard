package com.zfkirke0109.threatscanner.engine.report;

import com.zfkirke0109.threatscanner.engine.policy.Decision;
import com.zfkirke0109.threatscanner.engine.rules.RuleSet;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Typed result of one scan. Verdict and coverage are independent fields. An incomplete scan never carries
 * a digest or a verdict, so no prefix digest can be presented as a result. Schema 2 adds the decision's flags. Schema 3
 * adds the revision of the rule set checked, and evidence with its explanation, review and whether it was confirmed.
 */
public final class ScanReport {
    public static final int SCHEMA = 3;
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

    public final Verdict verdict;
    public final Coverage coverage;
    public final Reason reason;
    public final String sha256;
    public final long bytesRead;
    public final DatabaseIdentity database;
    public final List<Evidence> evidence;
    /** What else the decision says (issue 10.3): a disagreement, a withdrawal, a set-aside or an exception. */
    public final Set<Decision.Flag> flags;
    /** The revision of the rule set the file was checked against (issue 10.4); null when it was checked against none. */
    public final Long rules;

    private ScanReport(Verdict verdict, Coverage coverage, Reason reason, String sha256, long bytesRead,
                       DatabaseIdentity database, List<Evidence> evidence, Set<Decision.Flag> flags, Long rules) {
        if (bytesRead < 0) throw new IllegalArgumentException("Negative byte count");
        this.verdict = verdict;
        this.coverage = coverage;
        this.reason = reason;
        this.sha256 = sha256;
        this.bytesRead = bytesRead;
        this.database = database;
        this.evidence = List.copyOf(evidence);
        this.flags = Collections.unmodifiableSet(
            flags.isEmpty() ? EnumSet.noneOf(Decision.Flag.class) : EnumSet.copyOf(flags));
        this.rules = rules;
    }

    /** A whole-file result with nothing more to say than its verdict and evidence. */
    public static ScanReport complete(Verdict verdict, String sha256, long bytesRead, DatabaseIdentity database,
                                      List<Evidence> evidence) {
        return complete(verdict, sha256, bytesRead, database, evidence, Set.of());
    }

    /** A whole-file result that was checked against no rule set. */
    public static ScanReport complete(Verdict verdict, String sha256, long bytesRead, DatabaseIdentity database,
                                      List<Evidence> evidence, Set<Decision.Flag> flags) {
        return complete(verdict, sha256, bytesRead, database, evidence, flags, null);
    }

    /**
     * A whole-file result. Positive verdicts need evidence; NO_KNOWN_MATCH must have none. The flags fit the verdict:
     * a disagreement is a review with both sides as evidence, and an exception covers threat evidence. High confidence,
     * and only it, has evidence that a review confirmed. {@code rules} is the revision of the rule set checked, or null.
     */
    public static ScanReport complete(Verdict verdict, String sha256, long bytesRead, DatabaseIdentity database,
                                      List<Evidence> evidence, Set<Decision.Flag> flags, Long rules) {
        Objects.requireNonNull(verdict, "verdict");
        Objects.requireNonNull(evidence, "evidence");
        Objects.requireNonNull(flags, "flags");
        if (verdict == Verdict.NONE) throw new IllegalArgumentException("A complete scan has a verdict");
        if (sha256 == null || !SHA256.matcher(sha256).matches()) {
            throw new IllegalArgumentException("A complete scan has a lowercase SHA-256 digest");
        }
        if (database == null) throw new IllegalArgumentException("A verdict is stamped with the database checked");
        boolean positive = verdict != Verdict.NO_KNOWN_MATCH;
        if (positive == evidence.isEmpty()) {
            throw new IllegalArgumentException(positive ? "Positive verdicts need evidence" : "No match has no evidence");
        }
        if (flags.contains(Decision.Flag.DISAGREEMENT) && (verdict != Verdict.REVIEW || evidence.size() < 2)) {
            throw new IllegalArgumentException("A disagreement is a review with both sides as evidence");
        }
        if (flags.contains(Decision.Flag.EXCEPTED) && verdict != Verdict.REVIEW && verdict != Verdict.HIGH_CONFIDENCE) {
            throw new IllegalArgumentException("Only threat evidence can be excepted");
        }
        boolean confirmed = false;
        for (Evidence e : evidence) confirmed |= e.confirmed;
        if (confirmed != (verdict == Verdict.HIGH_CONFIDENCE)) {
            throw new IllegalArgumentException("High confidence, and only it, rests on evidence a review confirmed");
        }
        if (rules != null && (rules < 1 || rules > RuleSet.MAX_REVISION)) {
            throw new IllegalArgumentException("Not a rule set revision");
        }
        return new ScanReport(verdict, Coverage.COMPLETE, null, sha256, bytesRead, database, evidence, flags, rules);
    }

    /** A scan that stopped before a verdict. The database may be unknown, for example after process death. */
    public static ScanReport incomplete(Reason reason, long bytesRead, DatabaseIdentity database) {
        Objects.requireNonNull(reason, "reason");
        return new ScanReport(Verdict.NONE, Coverage.INCOMPLETE, reason, null, bytesRead, database, List.of(), Set.of(),
            null);
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof ScanReport)) return false;
        ScanReport o = (ScanReport) other;
        return verdict == o.verdict && coverage == o.coverage && reason == o.reason
            && Objects.equals(sha256, o.sha256) && bytesRead == o.bytesRead
            && Objects.equals(database, o.database) && evidence.equals(o.evidence) && flags.equals(o.flags)
            && Objects.equals(rules, o.rules);
    }

    @Override public int hashCode() {
        return Objects.hash(verdict, coverage, reason, sha256, bytesRead, database, evidence, flags, rules);
    }

    @Override public String toString() {
        return "ScanReport{" + verdict + ", " + coverage + (reason == null ? "" : ", " + reason)
            + (sha256 == null ? "" : ", " + sha256) + ", " + bytesRead + " bytes, " + database + ", " + evidence
            + (flags.isEmpty() ? "" : ", " + flags) + (rules == null ? "" : ", rules " + rules) + "}";
    }
}
