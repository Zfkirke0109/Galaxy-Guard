package com.zfkirke0109.threatscanner.engine.report;

import com.zfkirke0109.threatscanner.engine.archive.ArchiveEvent;
import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Issue 11.1: what checking an archive's members found. Each member that was read whole is decided as a file, as a picked
 * file is, and keeps its own {@link ScanReport}; a member that was not read keeps the reader's reason and has no report.
 * The verdict speaks for the members that were decided: a finding is kept whatever else was missed, and "no known match"
 * is said only when every member was decided and nothing about the archive or any member is ambiguous. Coverage and
 * verdict are independent fields, as in {@link PackageReport}.
 */
public final class ArchiveReport {
    public static final int SCHEMA = 1;

    /**
     * The strongest verdict among the members decided, where threat evidence outranks the project's test marker. NONE
     * when no member was decided, or when no member matched and the coverage is not complete.
     */
    public final Verdict verdict;
    /**
     * COMPLETE when every member was decided and nothing about the archive or any member is ambiguous, which an archive
     * without members can be; INCOMPLETE when no member was decided; otherwise PARTIAL.
     */
    public final Coverage coverage;
    /** The generation every member was checked against; null when no lookup answered, as for an archive without members. */
    public final DatabaseIdentity database;
    /** What kept the selected archive's listing from being whole, as the reader gave it. */
    public final Set<ArchiveEvent> events;
    /** The number of entries the selected archive's end record gives, or 0 when its directory could not be listed. */
    public final int listed;
    /** Every member the reader considered, in its order. */
    public final List<Member> members;

    /** One member: what the reader found, and the member decided as a file when it was read whole. */
    public static final class Member {
        /** The member's path, its digest and size when it was read, and its events, as the reader gave them. */
        public final ArchiveListing.Member listed;
        /**
         * The member decided as a file, about exactly the bytes the reader hashed; incomplete when its lookup failed or
         * the check was cancelled first. Null when the member was not read.
         */
        public final ScanReport report;

        public Member(ArchiveListing.Member listed, ScanReport report) {
            this.listed = Objects.requireNonNull(listed, "listed");
            if ((listed.sha256 == null) != (report == null)) {
                throw new IllegalArgumentException("A member read whole has a report, and only such a member: " + listed);
            }
            if (report != null) {
                if (report.bytesRead != listed.size) {
                    throw new IllegalArgumentException("A member's report counts the bytes the reader hashed: " + listed);
                }
                if (report.coverage == Coverage.COMPLETE && !report.sha256.equals(listed.sha256)) {
                    throw new IllegalArgumentException("A member's report is about the bytes the reader hashed: " + listed);
                }
                // The reader read the member whole, so only its lookup can have failed, or the check been cancelled.
                if (report.coverage != Coverage.COMPLETE && report.reason != Reason.DATABASE_UNAVAILABLE
                    && report.reason != Reason.CANCELLED) {
                    throw new IllegalArgumentException("A member read whole misses its verdict only at the lookup: " + report.reason);
                }
            }
            this.report = report;
        }

        /** Whether this member was decided, and nothing about it or its contents is ambiguous. */
        public boolean complete() {
            return report != null && report.coverage == Coverage.COMPLETE && listed.complete();
        }

        @Override public boolean equals(Object other) {
            if (!(other instanceof Member)) return false;
            Member o = (Member) other;
            return listed.equals(o.listed) && Objects.equals(report, o.report);
        }

        @Override public int hashCode() { return Objects.hash(listed, report); }

        @Override public String toString() { return listed + ": " + (report == null ? "not read" : report); }
    }

    private ArchiveReport(Verdict verdict, Coverage coverage, DatabaseIdentity database, Set<ArchiveEvent> events, int listed,
                          List<Member> members) {
        this.verdict = verdict;
        this.coverage = coverage;
        this.database = database;
        this.events = events;
        this.listed = listed;
        this.members = List.copyOf(members);
    }

    /**
     * Combines one report per member of [listing], in its order: null for each member that was not read, and a report
     * on the bytes the reader hashed for each one that was. Every lookup must have answered from the same generation.
     */
    public static ArchiveReport of(ArchiveListing listing, List<ScanReport> reports) {
        if (reports.size() != listing.members.size()) {
            throw new IllegalArgumentException("One report per member: " + listing.members.size() + " members, " + reports.size() + " reports");
        }
        List<Member> members = new ArrayList<>(reports.size());
        DatabaseIdentity database = null;
        Verdict strongest = null;
        int decided = 0;
        boolean whole = listing.events.isEmpty();
        for (int i = 0; i < reports.size(); i++) {
            Member member = new Member(listing.members.get(i), reports.get(i));
            members.add(member);
            whole &= member.complete();
            ScanReport report = member.report;
            if (report == null) continue;
            if (report.database != null) {
                if (database != null && !database.equals(report.database)) {
                    throw new IllegalArgumentException("An archive is checked against one generation: " + database + ", " + report.database);
                }
                database = report.database;
            }
            if (report.coverage == Coverage.COMPLETE) {
                decided++;
                if (PackageReport.rank(report.verdict) > PackageReport.rank(strongest)) strongest = report.verdict;
            }
        }
        Coverage coverage = whole ? Coverage.COMPLETE : decided == 0 ? Coverage.INCOMPLETE : Coverage.PARTIAL;
        Verdict verdict = strongest;
        if (strongest == null || strongest == Verdict.NO_KNOWN_MATCH) {
            // "No known match" is a claim about every member; one not decided, or read differently elsewhere, could match.
            // With no member decided there is no verdict at all, unless there was no member to decide.
            verdict = coverage == Coverage.COMPLETE ? Verdict.NO_KNOWN_MATCH : Verdict.NONE;
        }
        return new ArchiveReport(verdict, coverage, database, listing.events, listing.listed, members);
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof ArchiveReport)) return false;
        ArchiveReport o = (ArchiveReport) other;
        return verdict == o.verdict && coverage == o.coverage && Objects.equals(database, o.database) && events.equals(o.events)
            && listed == o.listed && members.equals(o.members);
    }

    @Override public int hashCode() { return Objects.hash(verdict, coverage, database, events, listed, members); }

    @Override public String toString() {
        return "ArchiveReport{" + verdict + ", " + coverage + ", " + database + ", " + listed + " listed, " + events + ", "
            + members + "}";
    }
}
