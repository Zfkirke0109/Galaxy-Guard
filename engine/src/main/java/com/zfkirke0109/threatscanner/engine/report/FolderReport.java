package com.zfkirke0109.threatscanner.engine.report;

import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Issue 11.2: what scanning a folder found. Each document that was read is decided as a picked file is, with the files
 * inside it when it starts like a ZIP, and keeps its own {@link ScanReport}; a document that was not read keeps its
 * reason. A folder whose own listing is not whole keeps its reasons. The verdict speaks for what was decided, as in
 * {@link ArchiveReport}: a finding is kept whatever else was missed, and "no known match" is said only when every
 * document and every file inside one was decided and every folder was listed whole. Coverage and verdict are independent
 * fields, as in {@link PackageReport}.
 */
public final class FolderReport {
    /**
     * The strongest verdict among the documents decided and the files inside them, where threat evidence outranks the
     * project's test marker. NONE when no document was decided, or when nothing matched and the coverage is not complete.
     */
    public final Verdict verdict;
    /**
     * COMPLETE when every document and every file inside one was decided and every folder was listed whole, which an
     * empty folder is; INCOMPLETE when no document was decided; otherwise PARTIAL.
     */
    public final Coverage coverage;
    /** The generation every lookup answered from; null when none answered, as for an empty folder. */
    public final DatabaseIdentity database;
    /** Every document the scan found, in its order. */
    public final List<Document> documents;
    /** Every folder whose own listing is not whole, in the scan's order. */
    public final List<Folder> folders;

    /** One document: its report when it was read, or why it was not. */
    public static final class Document {
        /** Its display names below the chosen folder, its own last. Names are data, kept as the provider gave them. */
        public final List<String> path;
        /** The document decided as a picked file is, or stopped before a verdict; null when it was not read. */
        public final ScanReport report;
        /** Why the document was not read; null when it was. */
        public final FolderEvent skipped;
        /**
         * For a document that starts like a ZIP: the files inside it, listed from the bytes its digest describes and
         * decided. Null otherwise, and when they were not checked.
         */
        public final ArchiveReport inside;
        /** Whether the document starts like a ZIP but the files inside it were not checked. */
        public final boolean insideUnchecked;

        public Document(List<String> path, ScanReport report, FolderEvent skipped, ArchiveReport inside, boolean insideUnchecked) {
            this.path = List.copyOf(path);
            if (this.path.isEmpty()) throw new IllegalArgumentException("A document has a name");
            if ((report == null) == (skipped == null)) {
                throw new IllegalArgumentException("A document is read, with a report, or not, with a reason: " + this.path);
            }
            if (skipped != null && !skipped.skipsDocument()) {
                throw new IllegalArgumentException("Not a reason a document is not read: " + skipped);
            }
            if ((inside != null || insideUnchecked) && (report == null || report.coverage != Coverage.COMPLETE)) {
                throw new IllegalArgumentException("Only a document decided has the files inside it checked: " + this.path);
            }
            if (inside != null && insideUnchecked) {
                throw new IllegalArgumentException("The files inside were checked, or they were not: " + this.path);
            }
            if (inside != null && inside.database != null && !inside.database.equals(report.database)) {
                throw new IllegalArgumentException("A document and the files inside it are checked against one generation: "
                    + report.database + ", " + inside.database);
            }
            this.report = report;
            this.skipped = skipped;
            this.inside = inside;
            this.insideUnchecked = insideUnchecked;
        }

        /** Whether this document and every file inside it were decided, with nothing about them ambiguous. */
        public boolean complete() {
            return report != null && report.coverage == Coverage.COMPLETE && !insideUnchecked
                && (inside == null || inside.coverage == Coverage.COMPLETE);
        }

        @Override public boolean equals(Object other) {
            if (!(other instanceof Document)) return false;
            Document o = (Document) other;
            return path.equals(o.path) && Objects.equals(report, o.report) && skipped == o.skipped
                && Objects.equals(inside, o.inside) && insideUnchecked == o.insideUnchecked;
        }

        @Override public int hashCode() { return Objects.hash(path, report, skipped, inside, insideUnchecked); }

        @Override public String toString() {
            return path + ": " + (report == null ? "not read, " + skipped : report)
                + (inside != null ? ", inside " + inside : insideUnchecked ? ", inside not checked" : "");
        }
    }

    /** A folder whose own listing is not whole, and why. */
    public static final class Folder {
        /** Its display names below the chosen folder; empty for the chosen folder itself. */
        public final List<String> path;
        /** Why its listing is not whole; never empty. */
        public final Set<FolderEvent> events;

        public Folder(List<String> path, Set<FolderEvent> events) {
            this.path = List.copyOf(path);
            if (events.isEmpty()) throw new IllegalArgumentException("A folder not listed whole has a reason: " + this.path);
            for (FolderEvent event : events) {
                if (!event.leavesFolder()) throw new IllegalArgumentException("Not a reason a folder is not listed whole: " + event);
            }
            this.events = Collections.unmodifiableSet(EnumSet.copyOf(events));
        }

        @Override public boolean equals(Object other) {
            if (!(other instanceof Folder)) return false;
            Folder o = (Folder) other;
            return path.equals(o.path) && events.equals(o.events);
        }

        @Override public int hashCode() { return Objects.hash(path, events); }

        @Override public String toString() { return path + ": " + events; }
    }

    private FolderReport(Verdict verdict, Coverage coverage, DatabaseIdentity database, List<Document> documents,
                         List<Folder> folders) {
        this.verdict = verdict;
        this.coverage = coverage;
        this.database = database;
        this.documents = documents;
        this.folders = folders;
    }

    /**
     * Combines the [documents] a scan found, in its order, and the [folders] whose own listings are not whole. Every
     * lookup must have answered from the same generation.
     */
    public static FolderReport of(List<Document> documents, List<Folder> folders) {
        List<Document> found = List.copyOf(documents);
        List<Folder> notWhole = List.copyOf(folders);
        DatabaseIdentity database = null;
        Verdict strongest = null;
        int decided = 0;
        boolean whole = notWhole.isEmpty();
        for (Document document : found) {
            whole &= document.complete();
            ScanReport report = document.report;
            if (report == null) continue;
            if (report.database != null) {
                if (database != null && !database.equals(report.database)) {
                    throw new IllegalArgumentException("A folder is checked against one generation: " + database + ", " + report.database);
                }
                database = report.database;
            }
            if (report.coverage != Coverage.COMPLETE) continue;
            decided++;
            if (PackageReport.rank(report.verdict) > PackageReport.rank(strongest)) strongest = report.verdict;
            // NONE inside is no finding: nothing inside was decided, or nothing matched while not every file was.
            Verdict inside = document.inside == null ? Verdict.NONE : document.inside.verdict;
            if (inside != Verdict.NONE && PackageReport.rank(inside) > PackageReport.rank(strongest)) strongest = inside;
        }
        Coverage coverage = whole ? Coverage.COMPLETE : decided == 0 ? Coverage.INCOMPLETE : Coverage.PARTIAL;
        Verdict verdict = strongest;
        if (strongest == null || strongest == Verdict.NO_KNOWN_MATCH) {
            // "No known match" is a claim about everything in the folder; a document, a file inside one or a folder that
            // was not all checked could match. With nothing decided there is no verdict at all, unless there was nothing.
            verdict = coverage == Coverage.COMPLETE ? Verdict.NO_KNOWN_MATCH : Verdict.NONE;
        }
        return new FolderReport(verdict, coverage, database, found, notWhole);
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof FolderReport)) return false;
        FolderReport o = (FolderReport) other;
        return verdict == o.verdict && coverage == o.coverage && Objects.equals(database, o.database)
            && documents.equals(o.documents) && folders.equals(o.folders);
    }

    @Override public int hashCode() { return Objects.hash(verdict, coverage, database, documents, folders); }

    @Override public String toString() {
        return "FolderReport{" + verdict + ", " + coverage + ", " + database + ", " + documents + ", not whole " + folders + "}";
    }
}
