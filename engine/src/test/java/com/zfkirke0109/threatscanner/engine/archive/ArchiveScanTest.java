package com.zfkirke0109.threatscanner.engine.archive;

import static com.zfkirke0109.threatscanner.engine.Check.equal;
import static com.zfkirke0109.threatscanner.engine.Check.fails;
import static com.zfkirke0109.threatscanner.engine.Check.that;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.ENCRYPTED;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.archive;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.file;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.utf8;
import static com.zfkirke0109.threatscanner.engine.archive.Zips.zip;

import com.zfkirke0109.threatscanner.engine.policy.Review;
import com.zfkirke0109.threatscanner.engine.report.ArchiveReport;
import com.zfkirke0109.threatscanner.engine.report.ArchiveScan;
import com.zfkirke0109.threatscanner.engine.report.Coverage;
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity;
import com.zfkirke0109.threatscanner.engine.report.DocumentScan;
import com.zfkirke0109.threatscanner.engine.report.Evidence;
import com.zfkirke0109.threatscanner.engine.report.Reason;
import com.zfkirke0109.threatscanner.engine.report.ScanReport;
import com.zfkirke0109.threatscanner.engine.report.Verdict;
import com.zfkirke0109.threatscanner.engine.rules.RuleSet;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

/**
 * Issue 11.1: each member of an archive that was read whole is decided as a file, against the same database and rules
 * as a picked file. A finding in a member is kept when other members were not read or something about the archive is
 * ambiguous, and "no known match" is said only when every member was decided and nothing about the archive or a member
 * is ambiguous. Every member is checked against one generation of the data. The archives are built from harmless text,
 * and the rules and database are synthetic.
 */
public final class ArchiveScanTest {
    private static final DatabaseIdentity DB =
        new DatabaseIdentity("synthetic", "0123456789abcdef0123", "2026-11-30T12:00:00Z", 1, 2);
    private static final DatabaseIdentity NEWER =
        new DatabaseIdentity("synthetic", "0123456789abcdef0124", "2026-12-01T12:00:00Z", 1, 3);
    /** 2001-01-01T00:00:00Z: a rule that expires in 2002 matches then, and not by any clock this test runs under. */
    private static final long NOW = 978_307_200_000L;
    /** 2004-11-09: after that rule expired. */
    private static final long LATER = 1_100_000_000_000L;
    private static final String MARKER = "Android Threat Scanner benign self-test v1\n";
    private static final String FLAGGED = "harmless text that a synthetic rule names\n";
    private static final String LISTED = "harmless text that the synthetic database lists\n";

    /** Looks digests up in the synthetic database, which lists only [LISTED], and records each digest asked. */
    private static final class Lookups implements DocumentScan.Lookup {
        final List<String> asked = new ArrayList<>();

        @Override public DocumentScan.LookupResult lookup(String sha256) throws Exception {
            asked.add(sha256);
            return new DocumentScan.LookupResult(sha256.equals(sha256(LISTED)), DB);
        }
    }

    private static String sha256(String text) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) hex.append(String.format("%02x", b));
        return hex.toString();
    }

    private static RuleSet rules(long revision, String... rules) throws Exception {
        return RuleSet.parse(("{'format':'ats-rules-v1','revision':" + revision + ",'rules':[" + String.join(",", rules) + "]}")
            .replace('\'', '"').getBytes(StandardCharsets.UTF_8));
    }

    /** An exact-file rule for [FLAGGED], labelled malware, which an independent reviewer promoted. */
    private static String promoted() throws Exception {
        return "{'id':'lab-11','version':1,'kind':'exact-hash','category':'malware','explanation':'A synthetic exact-file rule.',"
            + "'source':'lab','group':'lab',"
            + "'review':{'reviewer':'lab-reviewer','group':'independent-lab','date':'2026-11-30','promotes':true},"
            + "'match':{'sha256':'" + sha256(FLAGGED) + "'}}";
    }

    /** An exact-file rule for [FLAGGED], labelled potentially unwanted, which expires on 2002-01-01. */
    private static String expiring() throws Exception {
        return "{'id':'lab-12','version':1,'kind':'exact-hash','category':'pua','explanation':'A synthetic rule that expires.',"
            + "'source':'lab','group':'lab','expires':'2002-01-01','match':{'sha256':'" + sha256(FLAGGED) + "'}}";
    }

    private static ArchiveListing list(byte[] zip) {
        return ArchiveReader.read(ArchiveSource.of(zip), ArchiveReader.Limits.DEFAULT, () -> false, System::nanoTime);
    }

    private static ArchiveReport decide(ArchiveListing listing, DocumentScan.Lookup lookup, RuleSet rules) {
        return ArchiveScan.decide(listing, lookup, rules, NOW, () -> false);
    }

    private static List<List<String>> paths(ArchiveReport report) {
        return report.members.stream().map(member -> member.listed.path).collect(Collectors.toList());
    }

    /** A member that was read whole and decided as a file, with exactly the digest and size the reader found. */
    private static void decided(ArchiveReport.Member member, Verdict verdict, Long rules) {
        String where = member.listed.path.toString();
        that(member.report != null, where + " has a report");
        equal(Coverage.COMPLETE, member.report.coverage, where + " was decided");
        equal(verdict, member.report.verdict, where + "'s verdict");
        equal(member.listed.sha256, member.report.sha256, where + "'s report is about the bytes the reader hashed");
        equal(member.listed.size, member.report.bytesRead, where + "'s report counts the bytes the reader hashed");
        equal(DB, member.report.database, where + " was checked against the database");
        equal(rules, member.report.rules, where + " was checked against the rule set");
    }

    public static void testEachMemberReadIsDecidedAsAFile() throws Exception {
        byte[] zip = zip(file("notes.txt", "harmless notes\n"),
            file("inner.zip", zip(file("a.txt", "harmless inner a\n"))).deflated());
        ArchiveListing listing = list(zip);
        Lookups lookups = new Lookups();
        ArchiveReport report = decide(listing, lookups, rules(3));
        equal(List.of(List.of("notes.txt"), List.of("inner.zip"), List.of("inner.zip", "a.txt")), paths(report),
            "every member, in the reader's order");
        for (int i = 0; i < 3; i++) {
            equal(listing.members.get(i), report.members.get(i).listed, "the reader's member " + i + " is kept as found");
            decided(report.members.get(i), Verdict.NO_KNOWN_MATCH, 3L);
        }
        equal(listing.members.stream().map(member -> member.sha256).collect(Collectors.toList()), lookups.asked,
            "each member is looked up once, in order, a nested archive as a file too");
        equal(Verdict.NO_KNOWN_MATCH, report.verdict, "nothing inside matched");
        equal(Coverage.COMPLETE, report.coverage, "and every member was decided");
        equal(DB, report.database, "stamped with the database checked");
        equal(Set.of(), report.events, "the archive's own events");
        equal(2, report.listed, "the selected archive lists two entries");
        equal(report, decide(list(zip), new Lookups(), rules(3)), "the same archive, the same report");
        equal(report.hashCode(), decide(list(zip), new Lookups(), rules(3)).hashCode(), "and the same hash");
        that(!report.equals(decide(list(zip), new Lookups(), rules(4))), "members checked against another rule set differ");
    }

    public static void testALookupIsOfAWholeFileOnly() throws Exception {
        Lookups lookups = new Lookups();
        fails(IllegalArgumentException.class, () -> DocumentScan.lookUp("ABC", 3, lookups, () -> false));
        fails(IllegalArgumentException.class, () -> DocumentScan.lookUp(null, 3, lookups, () -> false));
        fails(IllegalArgumentException.class, () -> DocumentScan.lookUp(sha256("abc"), -1, lookups, () -> false));
        equal(List.of(), lookups.asked, "nothing was looked up for them");
        DocumentScan.Read read = DocumentScan.lookUp(sha256(LISTED), 7, lookups, () -> false);
        equal(null, read.stopped, "a whole file's digest is looked up");
        equal(7L, read.bytesRead, "with the size it was read at");
        equal(DB, read.database, "and the database that answered");
    }

    public static void testAFindingInAMemberIsKeptWhenOthersWereNotRead() throws Exception {
        ArchiveListing listing = list(zip(file("notes.txt", "harmless notes\n"), file("flagged.txt", FLAGGED),
            file("locked.txt", "harmless locked text\n").flags(ENCRYPTED)));
        ArchiveReport report = decide(listing, new Lookups(), rules(4, promoted()));
        equal(Verdict.HIGH_CONFIDENCE, report.verdict, "the member's finding speaks for the archive");
        equal(Coverage.PARTIAL, report.coverage, "but one member was not read");
        decided(report.members.get(0), Verdict.NO_KNOWN_MATCH, 4L);
        decided(report.members.get(1), Verdict.HIGH_CONFIDENCE, 4L);
        equal(List.of(new Evidence("lab", "lab-11:v1", Evidence.EXACT_HASH, "malware", "A synthetic exact-file rule.",
                new Review("lab-reviewer", "independent-lab", "2026-11-30", true), true)),
            report.members.get(1).report.evidence, "the finding keeps its evidence and what the reviewer confirmed");
        equal(null, report.members.get(2).report, "a member not read has no report");
        equal(Set.of(ArchiveEvent.ENCRYPTED), report.members.get(2).listed.events, "and keeps the reader's reason");

        ArchiveReport listed = decide(list(zip(file("listed.txt", LISTED), file("locked.txt", "harmless locked\n").flags(ENCRYPTED))),
            new Lookups(), rules(4));
        equal(Verdict.REVIEW, listed.verdict, "a member the database lists is a review");
        equal(Coverage.PARTIAL, listed.coverage, "kept beside the member that was not read");
        equal(List.of(new Evidence("synthetic", sha256(LISTED), Evidence.EXACT_HASH, "surveillance-associated")),
            listed.members.get(0).report.evidence, "the database's record of the member");
    }

    public static void testAFindingInANestedArchiveIsKept() throws Exception {
        ArchiveReport report = decide(list(zip(file("outer.txt", "harmless outer\n"),
            file("inner.zip", zip(file("flagged.txt", FLAGGED))).deflated())), new Lookups(), rules(4, promoted()));
        equal(Verdict.HIGH_CONFIDENCE, report.verdict, "a finding one level down");
        equal(Coverage.COMPLETE, report.coverage, "and everything was decided");
        decided(report.members.get(2), Verdict.HIGH_CONFIDENCE, 4L);
        equal(List.of("inner.zip", "flagged.txt"), report.members.get(2).listed.path, "named by its path through the archive");
        decided(report.members.get(1), Verdict.NO_KNOWN_MATCH, 4L);
    }

    public static void testNoKnownMatchOnlyWhenEveryMemberWasDecided() throws Exception {
        RuleSet none = rules(5);
        ArchiveReport locked = decide(list(zip(file("a.txt", "harmless a\n"), file("b.txt", "harmless b\n").flags(ENCRYPTED))),
            new Lookups(), none);
        equal(Verdict.NONE, locked.verdict, "an unread member could hold anything");
        equal(Coverage.PARTIAL, locked.coverage, "one of two members was decided");
        equal(DB, locked.database, "the decided member's database");

        ArchiveReport twins = decide(list(zip(file("same.txt", "harmless one\n"), file("same.txt", "harmless two\n"))),
            new Lookups(), none);
        decided(twins.members.get(0), Verdict.NO_KNOWN_MATCH, 5L);
        decided(twins.members.get(1), Verdict.NO_KNOWN_MATCH, 5L);
        equal(Verdict.NONE, twins.verdict, "another reader could take either file by that name");
        equal(Coverage.PARTIAL, twins.coverage, "so a duplicate name is not complete coverage");

        ArchiveReport hidden = decide(list(archive().add(file("a.txt", "harmless a\n"))
            .beforeDirectory(utf8("harmless bytes that no entry accounts for")).build()), new Lookups(), none);
        equal(Set.of(ArchiveEvent.UNREFERENCED_DATA), hidden.events, "the archive's own event");
        equal(Verdict.NONE, hidden.verdict, "a reader of local headers could find more");
        equal(Coverage.PARTIAL, hidden.coverage, "even though every member was decided");

        ArchiveReport deep = decide(list(zip(file("middle.zip", zip(file("deep.zip", zip(file("a.txt", "harmless deep\n"))))))),
            new Lookups(), none);
        equal(List.of(List.of("middle.zip"), List.of("middle.zip", "deep.zip")), paths(deep), "the archive too deep is a file");
        equal(Set.of(ArchiveEvent.TOO_DEEP), deep.members.get(1).listed.contents, "whose members were not listed");
        decided(deep.members.get(1), Verdict.NO_KNOWN_MATCH, 5L);
        equal(Verdict.NONE, deep.verdict, "its members could hold anything");
        equal(Coverage.PARTIAL, deep.coverage, "so it is not complete");
    }

    public static void testAnArchiveWithNothingDecidedIsIncomplete() throws Exception {
        Lookups lookups = new Lookups();
        ArchiveReport locked = decide(list(zip(file("a.txt", "harmless a\n").flags(ENCRYPTED),
            file("b.txt", "harmless b\n").flags(ENCRYPTED))), lookups, rules(6));
        equal(Verdict.NONE, locked.verdict, "no member was read");
        equal(Coverage.INCOMPLETE, locked.coverage, "so nothing inside was checked");
        equal(null, locked.database, "and no database was consulted");
        equal(Arrays.asList(null, null), locked.members.stream().map(member -> member.report).collect(Collectors.toList()),
            "neither member has a report");

        byte[] whole = zip(file("a.txt", "harmless a\n"));
        ArchiveReport cut = decide(list(Arrays.copyOf(whole, whole.length - 5)), lookups, rules(6));
        equal(Set.of(ArchiveEvent.NOT_READABLE), cut.events, "a file cut short has no directory to read");
        equal(List.of(), cut.members, "and no members");
        equal(0, cut.listed, "and lists nothing");
        equal(Verdict.NONE, cut.verdict, "no verdict");
        equal(Coverage.INCOMPLETE, cut.coverage, "nothing inside was checked");
        equal(List.of(), lookups.asked, "and nothing was looked up");
    }

    public static void testAnArchiveWithoutFilesMatchesNothing() throws Exception {
        Lookups lookups = new Lookups();
        ArchiveReport report = decide(list(zip(file("empty/", ""))), lookups, rules(7));
        equal(List.of(), report.members, "a directory entry is not a member");
        equal(Coverage.COMPLETE, report.coverage, "nothing was missed");
        equal(Verdict.NO_KNOWN_MATCH, report.verdict, "and nothing inside matched");
        equal(null, report.database, "no member needed the database");
        equal(1, report.listed, "the one entry was listed");
        equal(List.of(), lookups.asked, "nothing was looked up");
    }

    public static void testTheProjectMarkerInsideAnArchive() throws Exception {
        ArchiveReport marker = decide(list(zip(file("self-test.txt", MARKER), file("notes.txt", "harmless notes\n"))),
            new Lookups(), rules(8));
        decided(marker.members.get(0), Verdict.SELF_TEST, 8L);
        equal(Verdict.SELF_TEST, marker.verdict, "the marker inside an archive is found");
        equal(Coverage.COMPLETE, marker.coverage, "and everything was decided");

        ArchiveReport partial = decide(list(zip(file("self-test.txt", MARKER),
            file("locked.txt", "harmless locked\n").flags(ENCRYPTED))), new Lookups(), rules(8));
        equal(Verdict.SELF_TEST, partial.verdict, "the marker is kept beside a member that was not read");
        equal(Coverage.PARTIAL, partial.coverage, "with partial coverage");

        ArchiveReport threat = decide(list(zip(file("self-test.txt", MARKER), file("listed.txt", LISTED))),
            new Lookups(), rules(8));
        equal(Verdict.REVIEW, threat.verdict, "threat evidence outranks the marker");
    }

    public static void testAMemberWhoseLookupFailsHasNoVerdict() throws Exception {
        String broken = sha256("harmless text the database cannot look up\n");
        DocumentScan.Lookup failing = digest -> {
            if (digest.equals(broken)) throw new IllegalStateException("synthetic database failure");
            return new DocumentScan.LookupResult(digest.equals(sha256(LISTED)), DB);
        };
        ArchiveReport report = decide(list(zip(file("a.txt", "harmless a\n"),
            file("broken.txt", "harmless text the database cannot look up\n"))), failing, rules(9));
        ScanReport failed = report.members.get(1).report;
        equal(Coverage.INCOMPLETE, failed.coverage, "a member whose lookup failed was not decided");
        equal(Reason.DATABASE_UNAVAILABLE, failed.reason, "because the database could not answer");
        equal(null, failed.sha256, "and its report carries no digest");
        equal(report.members.get(1).listed.size, failed.bytesRead, "though the member was read whole");
        equal(broken, report.members.get(1).listed.sha256, "and the reader's digest of it stays in the listing");
        equal(Verdict.NONE, report.verdict, "an undecided member could match");
        equal(Coverage.PARTIAL, report.coverage, "one of two members was decided");

        ArchiveReport kept = decide(list(zip(file("listed.txt", LISTED),
            file("broken.txt", "harmless text the database cannot look up\n"))), failing, rules(9));
        equal(Verdict.REVIEW, kept.verdict, "a finding is kept beside a member whose lookup failed");
        equal(Coverage.PARTIAL, kept.coverage, "with partial coverage");

        ArchiveReport none = decide(list(zip(file("broken.txt", "harmless text the database cannot look up\n"))), failing,
            rules(9));
        equal(Coverage.INCOMPLETE, none.coverage, "no member was decided");
        equal(Verdict.NONE, none.verdict, "so there is no verdict");
    }

    public static void testCancellationLeavesTheRestUndecided() throws Exception {
        ArchiveListing listing = list(zip(file("a.txt", "harmless a\n"), file("b.txt", "harmless b\n"),
            file("c.txt", "harmless c\n")));
        AtomicBoolean cancelled = new AtomicBoolean();
        Lookups lookups = new Lookups();
        DocumentScan.Lookup cancelsAfterOne = digest -> {
            DocumentScan.LookupResult result = lookups.lookup(digest);
            cancelled.set(true);
            return result;
        };
        ArchiveReport report = ArchiveScan.decide(listing, cancelsAfterOne, rules(10), NOW, cancelled::get);
        equal(1, lookups.asked.size(), "nothing is looked up once the check is cancelled");
        equal(Reason.CANCELLED, report.members.get(0).report.reason, "a cancelled lookup decides nothing");
        for (int i = 1; i < 3; i++) {
            equal(Coverage.INCOMPLETE, report.members.get(i).report.coverage, "member " + i + " was not decided");
            equal(Reason.CANCELLED, report.members.get(i).report.reason, "because the check was cancelled");
        }
        equal(Coverage.INCOMPLETE, report.coverage, "no member was decided");
        equal(Verdict.NONE, report.verdict, "no verdict");

        Lookups never = new Lookups();
        ArchiveReport before = ArchiveScan.decide(listing, never, rules(10), NOW, () -> true);
        equal(List.of(), never.asked, "a check cancelled before it starts looks nothing up");
        equal(Coverage.INCOMPLETE, before.coverage, "and decides nothing");
    }

    public static void testEveryMemberIsCheckedAgainstOneGeneration() throws Exception {
        ArchiveListing listing = list(zip(file("a.txt", "harmless a\n"), file("b.txt", "harmless b\n")));
        List<String> asked = new ArrayList<>();
        DocumentScan.Lookup changing = digest -> {
            asked.add(digest);
            return new DocumentScan.LookupResult(false, asked.size() == 1 ? DB : NEWER);
        };
        fails(IllegalArgumentException.class, () -> decide(listing, changing, rules(11)));
    }

    public static void testMembersAreDecidedAtTheGivenTime() throws Exception {
        ArchiveListing listing = list(zip(file("flagged.txt", FLAGGED)));
        RuleSet set = rules(12, expiring());
        equal(Verdict.REVIEW, ArchiveScan.decide(listing, new Lookups(), set, NOW, () -> false).verdict,
            "the rule matches before it expires");
        equal(Verdict.NO_KNOWN_MATCH, ArchiveScan.decide(listing, new Lookups(), set, LATER, () -> false).verdict,
            "and not after");
        ArchiveReport unchecked = ArchiveScan.decide(listing, new Lookups(), null, NOW, () -> false);
        equal(null, unchecked.members.get(0).report.rules, "without a rule set, none was checked");
        equal(Verdict.NO_KNOWN_MATCH, unchecked.verdict, "and only the database could match");
    }

    public static void testTheReportKeepsItsInvariants() throws Exception {
        ArchiveListing listing = list(zip(file("a.txt", "harmless a\n"), file("b.txt", "harmless b\n").flags(ENCRYPTED)));
        ArchiveListing.Member read = listing.members.get(0);
        ScanReport right = ScanReport.complete(Verdict.NO_KNOWN_MATCH, read.sha256, read.size, DB, List.of());
        ArchiveReport.of(listing, Arrays.asList(right, null));
        fails(IllegalArgumentException.class, () -> ArchiveReport.of(listing, List.of(right)));
        fails(IllegalArgumentException.class, () -> ArchiveReport.of(listing, Arrays.asList(right, null, null)));
        fails(IllegalArgumentException.class, () -> ArchiveReport.of(listing, Arrays.asList(null, null)));
        fails(IllegalArgumentException.class, () -> ArchiveReport.of(listing, Arrays.asList(right, right)));
        String other = sha256("harmless other\n");
        fails(IllegalArgumentException.class, () -> ArchiveReport.of(listing,
            Arrays.asList(ScanReport.complete(Verdict.NO_KNOWN_MATCH, other, read.size, DB, List.of()), null)));
        fails(IllegalArgumentException.class, () -> ArchiveReport.of(listing,
            Arrays.asList(ScanReport.complete(Verdict.NO_KNOWN_MATCH, read.sha256, read.size + 1, DB, List.of()), null)));
        fails(IllegalArgumentException.class, () -> ArchiveReport.of(listing,
            Arrays.asList(ScanReport.incomplete(Reason.CANCELLED, read.size - 1, null), null)));
        ArchiveReport.of(listing, Arrays.asList(ScanReport.incomplete(Reason.CANCELLED, read.size, null), null));
        ArchiveReport.of(listing, Arrays.asList(ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, read.size, DB), null));
        // A member read whole can only miss its verdict at the lookup: reading it is the reader's business.
        for (Reason reading : List.of(Reason.READ_ERROR, Reason.OVERSIZE, Reason.STALLED, Reason.TIMED_OUT, Reason.CHANGED)) {
            fails(IllegalArgumentException.class, () -> ArchiveReport.of(listing,
                Arrays.asList(ScanReport.incomplete(reading, read.size, null), null)));
        }

        List<ScanReport> reports = new ArrayList<>(Arrays.asList(right, null));
        ArchiveReport report = ArchiveReport.of(listing, reports);
        reports.set(0, null);
        equal(right, report.members.get(0).report, "the report keeps its own copy");
        fails(UnsupportedOperationException.class, () -> report.members.clear());
    }
}
