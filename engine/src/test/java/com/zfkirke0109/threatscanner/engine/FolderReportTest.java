package com.zfkirke0109.threatscanner.engine;

import static com.zfkirke0109.threatscanner.engine.Check.equal;
import static com.zfkirke0109.threatscanner.engine.Check.fails;
import static com.zfkirke0109.threatscanner.engine.Check.that;

import com.zfkirke0109.threatscanner.engine.archive.ArchiveEvent;
import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing;
import com.zfkirke0109.threatscanner.engine.policy.Review;
import com.zfkirke0109.threatscanner.engine.report.ArchiveReport;
import com.zfkirke0109.threatscanner.engine.report.Coverage;
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity;
import com.zfkirke0109.threatscanner.engine.report.DocumentScan;
import com.zfkirke0109.threatscanner.engine.report.Evidence;
import com.zfkirke0109.threatscanner.engine.report.FolderEvent;
import com.zfkirke0109.threatscanner.engine.report.FolderReport;
import com.zfkirke0109.threatscanner.engine.report.Reason;
import com.zfkirke0109.threatscanner.engine.report.ScanReport;
import com.zfkirke0109.threatscanner.engine.report.Verdict;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Issue 11.2: what scanning a folder found. Each document the scan read is decided as a picked file is, and the folder's
 * verdict is the strongest finding among the documents and the files inside them, where threat evidence outranks the
 * project's test marker. A finding is kept whatever else was missed; "no known match" is said only when every document
 * and every file inside one was decided and every folder was listed whole; and the whole folder is checked against one
 * generation of the data. Digests, records and reviews are synthetic.
 */
public final class FolderReportTest {
    private static final DatabaseIdentity DB =
        new DatabaseIdentity("synthetic", "0123456789abcdef0123", "2026-11-30T12:00:00Z", 1, 2);
    private static final DatabaseIdentity NEWER =
        new DatabaseIdentity("synthetic", "0123456789abcdef0124", "2026-12-01T12:00:00Z", 1, 3);
    private static final Review PROMOTES = new Review("lab-reviewer", "independent-lab", "2026-11-30", true);
    private static final Evidence CONFIRMED =
        new Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", "A synthetic record.", PROMOTES, true);

    /** The reasons a document is not read, and the reasons a folder is not listed whole. */
    private static final Set<FolderEvent> DOCUMENT_EVENTS = EnumSet.of(FolderEvent.VIRTUAL, FolderEvent.PARTIAL,
        FolderEvent.NOT_LOCAL, FolderEvent.CHANGED, FolderEvent.TIMED_OUT, FolderEvent.CANCELLED);
    private static final Set<FolderEvent> FOLDER_EVENTS = EnumSet.of(FolderEvent.TOO_DEEP, FolderEvent.LIMIT,
        FolderEvent.LOADING, FolderEvent.PROVIDER_ERROR, FolderEvent.ACCESS_DENIED, FolderEvent.READ_ERROR,
        FolderEvent.TIMED_OUT, FolderEvent.CANCELLED);

    /** A synthetic digest: [c] 64 times. */
    private static String digest(char c) {
        return String.valueOf(c).repeat(64);
    }

    private static ScanReport clean(char c) {
        return ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest(c), 3, DB, List.of());
    }

    private static ScanReport review(char c) {
        return ScanReport.complete(Verdict.REVIEW, digest(c), 3, DB,
            List.of(new Evidence("echap", digest(c), Evidence.EXACT_HASH, "surveillance-associated")));
    }

    private static ScanReport high(char c) {
        return ScanReport.complete(Verdict.HIGH_CONFIDENCE, digest(c), 3, DB, List.of(CONFIRMED));
    }

    private static ScanReport marker() {
        return ScanReport.complete(Verdict.SELF_TEST, DigestScanner.SELF_TEST, 43, DB, List.of(DocumentScan.SELF_TEST_EVIDENCE));
    }

    private static FolderReport.Document read(String name, ScanReport report) {
        return new FolderReport.Document(List.of(name), report, null, null, false);
    }

    private static FolderReport.Document skipped(String name, FolderEvent why) {
        return new FolderReport.Document(List.of(name), null, why, null, false);
    }

    private static FolderReport.Document holding(String name, ScanReport report, ArchiveReport inside) {
        return new FolderReport.Document(List.of(name), report, null, inside, false);
    }

    /** A document that starts like a ZIP, whose files inside were not checked. */
    private static FolderReport.Document unchecked(String name, ScanReport report) {
        return new FolderReport.Document(List.of(name), report, null, null, true);
    }

    private static FolderReport.Folder folder(List<String> path, FolderEvent... events) {
        return new FolderReport.Folder(path, Set.of(events));
    }

    private static FolderReport of(FolderReport.Document... documents) {
        return FolderReport.of(List.of(documents), List.of());
    }

    /** The files inside an archive, one per report, each read whole; and when [locked], one more that was not read. */
    private static ArchiveReport inside(boolean locked, ScanReport... reports) {
        List<ArchiveListing.Member> members = new ArrayList<>();
        List<ScanReport> all = new ArrayList<>(Arrays.asList(reports));
        for (int i = 0; i < reports.length; i++) {
            String sha256 = reports[i].coverage == Coverage.COMPLETE ? reports[i].sha256 : digest('0');
            members.add(new ArchiveListing.Member(List.of("m" + i), sha256, reports[i].bytesRead, Set.of(), null));
        }
        if (locked) {
            members.add(new ArchiveListing.Member(List.of("locked"), null, 0, Set.of(ArchiveEvent.ENCRYPTED), null));
            all.add(null);
        }
        return ArchiveReport.of(new ArchiveListing(members, Set.of(), members.size()), all);
    }

    private static ArchiveReport inside(ScanReport... reports) {
        return inside(false, reports);
    }

    public static void testEveryDocumentDecidedIsCompleteWithNoKnownMatch() {
        List<FolderReport.Document> documents = List.of(read("a.txt", clean('a')),
            new FolderReport.Document(List.of("sub", "b.txt"), clean('b'), null, null, false));
        FolderReport report = FolderReport.of(documents, List.of());
        equal(Verdict.NO_KNOWN_MATCH, report.verdict, "nothing matched");
        equal(Coverage.COMPLETE, report.coverage, "and every document was decided");
        equal(DB, report.database, "stamped with the generation checked");
        equal(documents, report.documents, "every document, in the scan's order");
        equal(List.of(), report.folders, "every folder was listed whole");
        FolderReport again = FolderReport.of(List.of(read("a.txt", clean('a')),
            new FolderReport.Document(List.of("sub", "b.txt"), clean('b'), null, null, false)), List.of());
        equal(report, again, "the same documents, the same report");
        equal(report.hashCode(), again.hashCode(), "and the same hash");
        that(!report.equals(FolderReport.of(List.of(read("a.txt", clean('a')), read("b.txt", clean('b'))), List.of())),
            "a document at another path makes another report");
        that(!report.equals(FolderReport.of(documents, List.of(folder(List.of("sub"), FolderEvent.LOADING)))),
            "and so does a folder not listed whole");
        that(!FolderReport.of(documents, List.of(folder(List.of("sub"), FolderEvent.LOADING)))
                .equals(FolderReport.of(documents, List.of(folder(List.of("sub"), FolderEvent.LIMIT)))),
            "or one not listed whole for another reason");
    }

    public static void testAFindingIsKeptWhenSomethingWasMissed() {
        FolderReport report = FolderReport.of(
            List.of(read("a.txt", review('a')), skipped("b.txt", FolderEvent.VIRTUAL),
                read("c.txt", ScanReport.incomplete(Reason.READ_ERROR, 0, null))),
            List.of(folder(List.of("sub"), FolderEvent.ACCESS_DENIED)));
        equal(Verdict.REVIEW, report.verdict, "the finding is kept");
        equal(Coverage.PARTIAL, report.coverage, "though not everything was checked");
        equal(DB, report.database, "stamped with the generation checked");
    }

    public static void testNoKnownMatchNeedsEveryDocumentAndFolder() {
        List<FolderReport.Document> missed = new ArrayList<>();
        for (FolderEvent why : DOCUMENT_EVENTS) missed.add(skipped("b", why));
        for (Reason why : List.of(Reason.READ_ERROR, Reason.ACCESS_DENIED, Reason.OVERSIZE, Reason.TIMED_OUT)) {
            missed.add(read("b", ScanReport.incomplete(why, 0, null)));
        }
        missed.add(read("b", ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, 3, null)));
        missed.add(unchecked("b.zip", clean('b')));
        missed.add(holding("b.zip", clean('b'), inside(true, clean('c'))));
        missed.add(holding("b.zip", clean('b'), inside(ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, 3, null))));
        for (FolderReport.Document document : missed) {
            FolderReport report = of(read("a", clean('a')), document);
            equal(Verdict.NONE, report.verdict, "no verdict beside " + document);
            equal(Coverage.PARTIAL, report.coverage, "one document decided, and not " + document);
        }
        List<List<String>> paths = List.of(List.of(), List.of("sub"), List.of("sub", "deeper"));
        for (FolderEvent why : FOLDER_EVENTS) {
            for (List<String> path : paths) {
                FolderReport report = FolderReport.of(List.of(read("a", clean('a'))), List.of(folder(path, why)));
                equal(Verdict.NONE, report.verdict, "no verdict when the folder " + path + " is " + why);
                equal(Coverage.PARTIAL, report.coverage, "and the folder " + path + " is not listed whole: " + why);
            }
        }
    }

    public static void testAFindingInsideADocumentCounts() {
        FolderReport inside = of(holding("a.zip", clean('a'), inside(clean('b'), high('c'))));
        equal(Verdict.HIGH_CONFIDENCE, inside.verdict, "a finding inside a document is the folder's");
        equal(Coverage.COMPLETE, inside.coverage, "and every file inside was decided");
        FolderReport locked = of(holding("a.zip", clean('a'), inside(true, review('b'))), read("c.txt", clean('c')));
        equal(Verdict.REVIEW, locked.verdict, "a finding inside is kept when another file inside was not read");
        equal(Coverage.PARTIAL, locked.coverage, "and then the folder was not all checked");
        equal(Verdict.HIGH_CONFIDENCE, of(holding("a.zip", review('a'), inside(high('c')))).verdict,
            "a file inside can outrank the document's own finding");
        equal(Verdict.HIGH_CONFIDENCE, of(holding("a.zip", high('a'), inside(review('c')))).verdict,
            "and the document's own finding the files inside");
        equal(Verdict.NO_KNOWN_MATCH, of(holding("a.zip", clean('a'), inside())).verdict,
            "an archive with no files inside is all checked");
    }

    public static void testTheStrongestFindingLeadsAndTheMarkerRanksBelowThreats() {
        equal(Verdict.REVIEW, of(read("m", marker()), read("r", review('d'))).verdict, "a review outranks the marker");
        equal(Verdict.REVIEW, of(read("r", review('d')), read("m", marker())).verdict, "in either order");
        equal(Verdict.HIGH_CONFIDENCE, of(read("r", review('d')), read("h", high('e')), read("m", marker())).verdict,
            "high confidence outranks a review");
        equal(Verdict.HIGH_CONFIDENCE, of(read("h", high('e')), read("r", review('d'))).verdict, "in either order");
        equal(Verdict.SELF_TEST, of(read("a", clean('a')), read("m", marker())).verdict, "the marker outranks no match");
        equal(Verdict.SELF_TEST, of(read("m", marker()), read("a", clean('a'))).verdict, "in either order");
        FolderReport partial = of(read("m", marker()), skipped("v", FolderEvent.NOT_LOCAL));
        equal(Verdict.SELF_TEST, partial.verdict, "the marker is kept when something was missed");
        equal(Coverage.PARTIAL, partial.coverage, "and the folder is then partly checked");
        equal(Verdict.SELF_TEST, of(holding("a.zip", clean('a'), inside(marker()))).verdict, "the marker counts inside too");
    }

    public static void testNothingDecidedHasNoVerdict() {
        FolderReport none = of(skipped("a", FolderEvent.NOT_LOCAL), read("b", ScanReport.incomplete(Reason.ACCESS_DENIED, 0, null)));
        equal(Verdict.NONE, none.verdict, "no document was decided");
        equal(Coverage.INCOMPLETE, none.coverage, "so nothing was checked");
        equal(null, none.database, "and no lookup answered");
        FolderReport refused = FolderReport.of(List.of(), List.of(folder(List.of(), FolderEvent.ACCESS_DENIED)));
        equal(Verdict.NONE, refused.verdict, "a folder whose listing was refused has no verdict");
        equal(Coverage.INCOMPLETE, refused.coverage, "and nothing in it was checked");
        equal(null, refused.database, "against no generation");
        FolderReport stopped = of(read("a", ScanReport.incomplete(Reason.CANCELLED, 3, DB)), skipped("b", FolderEvent.CANCELLED));
        equal(Verdict.NONE, stopped.verdict, "a lookup that answered before the scan stopped decides nothing");
        equal(Coverage.INCOMPLETE, stopped.coverage, "and checks nothing");
        equal(DB, stopped.database, "but names the generation it answered from");
    }

    public static void testAnEmptyFolderIsComplete() {
        FolderReport empty = FolderReport.of(List.of(), List.of());
        equal(Verdict.NO_KNOWN_MATCH, empty.verdict, "an empty folder holds no known match");
        equal(Coverage.COMPLETE, empty.coverage, "and all of it was checked");
        equal(null, empty.database, "with no lookup at all");
    }

    public static void testTheWholeFolderIsCheckedAgainstOneGeneration() throws Exception {
        ScanReport newer = ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest('b'), 3, NEWER, List.of());
        fails(IllegalArgumentException.class, () -> of(read("a", clean('a')), read("b", newer)));
        fails(IllegalArgumentException.class, () -> of(read("b", newer), read("a", clean('a'))));
        fails(IllegalArgumentException.class,
            () -> of(read("a", clean('a')), read("b", ScanReport.incomplete(Reason.CANCELLED, 3, NEWER))));
        fails(IllegalArgumentException.class, () -> holding("a.zip", clean('a'), inside(newer)));
        fails(IllegalArgumentException.class, () -> holding("b.zip", newer, inside(clean('c'))));
        ScanReport newerInside = ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest('c'), 3, NEWER, List.of());
        fails(IllegalArgumentException.class, () -> of(holding("a.zip", clean('a'), inside()), holding("b.zip", newer, inside(newerInside))));
        equal(DB, of(read("a", ScanReport.incomplete(Reason.READ_ERROR, 0, null)), read("b", clean('b'))).database,
            "a read that stopped before its lookup names no generation");
        equal(DB, of(holding("a.zip", clean('a'), inside())).database, "nor does an archive with no files inside");
    }

    public static void testADocumentIsReadOrSkippedAndNotBoth() throws Exception {
        FolderReport.Document document = new FolderReport.Document(List.of("sub", "a.txt"), clean('a'), null, null, false);
        equal(List.of("sub", "a.txt"), document.path, "its path below the chosen folder");
        equal(clean('a'), document.report, "its report");
        equal(null, document.skipped, "and no reason it was not read");
        FolderReport.Document virtual = skipped("v", FolderEvent.VIRTUAL);
        equal(null, virtual.report, "a document not read has no report");
        equal(FolderEvent.VIRTUAL, virtual.skipped, "and keeps its reason");
        for (FolderEvent why : DOCUMENT_EVENTS) equal(why, skipped("d", why).skipped, "a document can be " + why);
        fails(IllegalArgumentException.class, () -> new FolderReport.Document(List.of("a"), null, null, null, false));
        fails(IllegalArgumentException.class,
            () -> new FolderReport.Document(List.of("a"), clean('a'), FolderEvent.VIRTUAL, null, false));
        for (FolderEvent why : EnumSet.complementOf(EnumSet.copyOf(DOCUMENT_EVENTS))) {
            fails(IllegalArgumentException.class, () -> skipped("a", why));
        }
        fails(IllegalArgumentException.class, () -> new FolderReport.Document(List.of(), clean('a'), null, null, false));
        fails(NullPointerException.class, () -> new FolderReport.Document(null, clean('a'), null, null, false));
        fails(NullPointerException.class, () -> new FolderReport.Document(Arrays.asList("a", null), clean('a'), null, null, false));
        equal(read("a", clean('a')), read("a", clean('a')), "documents alike are equal");
        equal(read("a", clean('a')).hashCode(), read("a", clean('a')).hashCode(), "with one hash");
        that(!read("a", clean('a')).equals(read("a", review('a'))), "another report, another document");
        that(!read("a", clean('a')).equals(unchecked("a", clean('a'))), "and so do files inside not checked");
        that(!skipped("a", FolderEvent.VIRTUAL).equals(skipped("a", FolderEvent.PARTIAL)), "and another reason");
        that(!holding("a", clean('a'), inside(clean('b'))).equals(holding("a", clean('a'), inside(clean('c')))),
            "and other files inside");
    }

    public static void testOnlyADocumentDecidedHasItsFilesInsideChecked() throws Exception {
        ScanReport stopped = ScanReport.incomplete(Reason.READ_ERROR, 0, null);
        fails(IllegalArgumentException.class, () -> new FolderReport.Document(List.of("a.zip"), stopped, null, inside(clean('b')), false));
        fails(IllegalArgumentException.class, () -> new FolderReport.Document(List.of("a.zip"), stopped, null, null, true));
        fails(IllegalArgumentException.class,
            () -> new FolderReport.Document(List.of("a.zip"), null, FolderEvent.VIRTUAL, inside(clean('b')), false));
        fails(IllegalArgumentException.class, () -> new FolderReport.Document(List.of("a.zip"), null, FolderEvent.VIRTUAL, null, true));
        fails(IllegalArgumentException.class,
            () -> new FolderReport.Document(List.of("a.zip"), clean('a'), null, inside(clean('b')), true));
        that(read("a", clean('a')).complete(), "a document decided is all checked");
        that(read("m", marker()).complete(), "the marker too");
        that(holding("a.zip", review('a'), inside(clean('b'))).complete(), "and one whose files inside were all decided");
        that(!unchecked("a.zip", clean('a')).complete(), "but not one whose files inside were not checked");
        that(!holding("a.zip", clean('a'), inside(true, clean('b'))).complete(), "nor one with a file inside not read");
        that(!read("a", stopped).complete(), "nor one whose read stopped");
        for (FolderEvent why : DOCUMENT_EVENTS) that(!skipped("a", why).complete(), "nor one not read: " + why);
    }

    public static void testAFolderNotListedWholeKeepsItsReasons() throws Exception {
        FolderReport.Folder root = new FolderReport.Folder(List.of(), EnumSet.of(FolderEvent.LOADING, FolderEvent.PROVIDER_ERROR));
        equal(List.of(), root.path, "the chosen folder itself has no path below it");
        equal(EnumSet.of(FolderEvent.LOADING, FolderEvent.PROVIDER_ERROR), root.events, "and keeps every reason");
        for (FolderEvent why : FOLDER_EVENTS) equal(Set.of(why), folder(List.of("sub"), why).events, "a folder can be " + why);
        fails(IllegalArgumentException.class, () -> new FolderReport.Folder(List.of("sub"), Set.of()));
        fails(IllegalArgumentException.class, () -> new FolderReport.Folder(List.of("sub"), EnumSet.noneOf(FolderEvent.class)));
        for (FolderEvent why : EnumSet.complementOf(EnumSet.copyOf(FOLDER_EVENTS))) {
            fails(IllegalArgumentException.class, () -> folder(List.of("sub"), why));
            fails(IllegalArgumentException.class, () -> folder(List.of("sub"), FolderEvent.LOADING, why));
        }
        fails(NullPointerException.class, () -> new FolderReport.Folder(null, Set.of(FolderEvent.LOADING)));
        fails(NullPointerException.class, () -> new FolderReport.Folder(List.of("sub"), null));
        fails(NullPointerException.class, () -> new FolderReport.Folder(Arrays.asList("sub", null), Set.of(FolderEvent.LOADING)));
        equal(folder(List.of("sub"), FolderEvent.LOADING), new FolderReport.Folder(List.of("sub"), EnumSet.of(FolderEvent.LOADING)),
            "folders alike are equal");
        equal(folder(List.of("sub"), FolderEvent.LOADING).hashCode(),
            new FolderReport.Folder(List.of("sub"), EnumSet.of(FolderEvent.LOADING)).hashCode(), "with one hash");
        that(!folder(List.of("sub"), FolderEvent.LOADING).equals(folder(List.of("sub"), FolderEvent.LIMIT)), "another reason, another folder");
        that(!folder(List.of("sub"), FolderEvent.LOADING).equals(folder(List.of("other"), FolderEvent.LOADING)), "and another path");
    }

    public static void testTheReportKeepsItsOwnCopies() throws Exception {
        List<String> path = new ArrayList<>(List.of("sub", "a.txt"));
        FolderReport.Document document = new FolderReport.Document(path, clean('a'), null, null, false);
        path.add("later");
        equal(List.of("sub", "a.txt"), document.path, "a document keeps its own path");
        Set<FolderEvent> events = EnumSet.of(FolderEvent.LOADING);
        List<String> where = new ArrayList<>(List.of("sub"));
        FolderReport.Folder folder = new FolderReport.Folder(where, events);
        events.add(FolderEvent.LIMIT);
        where.add("later");
        equal(EnumSet.of(FolderEvent.LOADING), folder.events, "a folder keeps its own reasons");
        equal(List.of("sub"), folder.path, "and its own path");
        List<FolderReport.Document> documents = new ArrayList<>(List.of(document));
        List<FolderReport.Folder> folders = new ArrayList<>(List.of(folder));
        FolderReport report = FolderReport.of(documents, folders);
        documents.add(read("b", review('b')));
        folders.clear();
        equal(List.of(document), report.documents, "the report keeps its own documents");
        equal(List.of(folder), report.folders, "and its own folders");
        fails(UnsupportedOperationException.class, () -> report.documents.add(read("c", clean('c'))));
        fails(UnsupportedOperationException.class, () -> report.folders.add(folder));
        fails(UnsupportedOperationException.class, () -> document.path.add("x"));
        fails(UnsupportedOperationException.class, () -> folder.path.add("x"));
        fails(UnsupportedOperationException.class, () -> folder.events.add(FolderEvent.LIMIT));
        fails(NullPointerException.class, () -> FolderReport.of(null, List.of()));
        fails(NullPointerException.class, () -> FolderReport.of(List.of(), null));
        fails(NullPointerException.class, () -> FolderReport.of(Arrays.asList(document, null), List.of()));
        fails(NullPointerException.class, () -> FolderReport.of(List.of(), Arrays.asList(folder, null)));
    }

    public static void testEachEventSkipsADocumentOrLeavesAFolder() {
        Set<FolderEvent> either = EnumSet.copyOf(DOCUMENT_EVENTS);
        either.addAll(FOLDER_EVENTS);
        equal(EnumSet.allOf(FolderEvent.class), either, "every reason is about a document or a folder");
        for (FolderEvent why : FolderEvent.values()) {
            equal(DOCUMENT_EVENTS.contains(why), why.skipsDocument(), why + " keeps a document from being read");
            equal(FOLDER_EVENTS.contains(why), why.leavesFolder(), why + " keeps a folder from being listed whole");
        }
    }
}
