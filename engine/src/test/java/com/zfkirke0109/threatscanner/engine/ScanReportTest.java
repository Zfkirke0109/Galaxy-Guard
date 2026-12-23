package com.zfkirke0109.threatscanner.engine;

import static com.zfkirke0109.threatscanner.engine.Check.equal;
import static com.zfkirke0109.threatscanner.engine.Check.fails;
import static com.zfkirke0109.threatscanner.engine.Check.that;

import com.zfkirke0109.threatscanner.engine.identity.SignerSet;
import com.zfkirke0109.threatscanner.engine.policy.Decision;
import com.zfkirke0109.threatscanner.engine.policy.Release;
import com.zfkirke0109.threatscanner.engine.policy.Review;
import com.zfkirke0109.threatscanner.engine.policy.Subject;
import com.zfkirke0109.threatscanner.engine.report.Coverage;
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity;
import com.zfkirke0109.threatscanner.engine.report.DocumentScan;
import com.zfkirke0109.threatscanner.engine.report.Evidence;
import com.zfkirke0109.threatscanner.engine.report.Reason;
import com.zfkirke0109.threatscanner.engine.report.ScanReport;
import com.zfkirke0109.threatscanner.engine.report.Verdict;
import com.zfkirke0109.threatscanner.engine.rules.Facts;
import com.zfkirke0109.threatscanner.engine.rules.RuleSet;
import java.io.ByteArrayInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public final class ScanReportTest {
    private static final DatabaseIdentity DB =
        new DatabaseIdentity("echap", "426156175adc84af7fbdd41486c046f9ecb40436", "2026-10-20T19:19:33Z", 3228, 1);
    private static final String ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    private static final String MARKER_TEXT = "Android Threat Scanner benign self-test v1\n";

    private static DocumentScan.Opener text(String value) {
        return () -> new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8));
    }

    private static DocumentScan.Lookup listing(boolean listed, AtomicInteger calls) {
        return digest -> {
            calls.incrementAndGet();
            return new DocumentScan.LookupResult(listed, DB);
        };
    }

    private static ScanReport run(DocumentScan.Opener opener, AtomicInteger calls, long limit) {
        return DocumentScan.run(opener, listing(false, calls), () -> false, limit);
    }

    public static void testCompleteVerdicts() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        ScanReport marker = run(text(MARKER_TEXT), calls, 1024);
        equal(Verdict.SELF_TEST, marker.verdict, "marker verdict");
        equal(Coverage.COMPLETE, marker.coverage, "marker coverage");
        equal(DigestScanner.SELF_TEST, marker.sha256, "marker digest");
        equal(43L, marker.bytesRead, "marker byte count");
        that(marker.evidence.size() == 1 && marker.evidence.get(0).source.equals("project-self-test"), "marker evidence");

        ScanReport listed = DocumentScan.run(text("abc"), listing(true, calls), () -> false, 3);
        equal(Verdict.REVIEW, listed.verdict, "listed digest is review-level");
        equal("echap", listed.evidence.get(0).source, "listed evidence source");
        equal("surveillance-associated", listed.evidence.get(0).category, "listed evidence category");
        equal(ABC, listed.sha256, "listed digest");

        ScanReport clean = run(text("abc"), calls, 3);
        equal(Verdict.NO_KNOWN_MATCH, clean.verdict, "no match");
        equal(null, clean.reason, "complete scans have no reason");
        that(clean.evidence.isEmpty(), "no evidence for no match");
        equal(DB, clean.database, "database identity is stamped");
        for (ScanReport report : List.of(marker, listed, clean)) {
            equal(Set.of(), report.flags, "nothing more to say: " + report.verdict);
        }
    }

    /** Issue 10.1: the test marker listed by a source is a disagreement, not a self-test that hides the listing. */
    public static void testAListedMarkerIsADisagreement() throws Exception {
        ScanReport report = DocumentScan.run(text(MARKER_TEXT), listing(true, new AtomicInteger()), () -> false, 1024);
        equal(Verdict.REVIEW, report.verdict, "a marker that a source lists is a review");
        equal(List.of(new Evidence("echap", DigestScanner.SELF_TEST, Evidence.EXACT_HASH, "surveillance-associated"),
                DocumentScan.SELF_TEST_EVIDENCE), report.evidence, "both sides, the source's record first");
        equal(Coverage.COMPLETE, report.coverage, "a disagreement is still a complete scan");
        equal(Set.of(Decision.Flag.DISAGREEMENT), report.flags, "issue 10.3: the report says the sources disagree");
    }

    /**
     * Issue 10.3: a report carries what else its decision says, and only what fits its verdict. A disagreement is a
     * review with both sides as evidence; an exception covers threat evidence; a withdrawal or a set-aside can go with
     * any verdict, even no known match. A stopped scan has no decision, so it has nothing more to say.
     */
    public static void testFlagsFitTheVerdict() throws Exception {
        Evidence listing = new Evidence("echap", ABC, Evidence.EXACT_HASH, "surveillance-associated");
        List<Evidence> bothSides = List.of(listing, DocumentScan.SELF_TEST_EVIDENCE);
        Set<Decision.Flag> disagreement = EnumSet.of(Decision.Flag.DISAGREEMENT);
        equal(disagreement, ScanReport.complete(Verdict.REVIEW, ABC, 3, DB, bothSides, disagreement).flags,
            "a review with both sides");
        fails(IllegalArgumentException.class,
            () -> ScanReport.complete(Verdict.REVIEW, ABC, 3, DB, List.of(listing), disagreement));
        fails(IllegalArgumentException.class,
            () -> ScanReport.complete(Verdict.HIGH_CONFIDENCE, ABC, 3, DB, bothSides, disagreement));
        fails(IllegalArgumentException.class,
            () -> ScanReport.complete(Verdict.SELF_TEST, ABC, 3, DB, bothSides, disagreement));

        Set<Decision.Flag> excepted = EnumSet.of(Decision.Flag.EXCEPTED);
        equal(excepted, ScanReport.complete(Verdict.REVIEW, ABC, 3, DB, List.of(listing), excepted).flags,
            "an exception covers threat evidence in a review");
        equal(excepted, ScanReport.complete(Verdict.HIGH_CONFIDENCE, ABC, 3, DB, List.of(CONFIRMED), excepted).flags,
            "and in a high-confidence result");
        fails(IllegalArgumentException.class, () -> ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, DB, List.of(), excepted));
        fails(IllegalArgumentException.class,
            () -> ScanReport.complete(Verdict.SELF_TEST, ABC, 3, DB, List.of(DocumentScan.SELF_TEST_EVIDENCE), excepted));

        Set<Decision.Flag> corrected = EnumSet.of(Decision.Flag.WITHDRAWN, Decision.Flag.SET_ASIDE);
        equal(corrected, ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, DB, List.of(), corrected).flags,
            "a withdrawal or a set-aside can leave no known match");
        fails(NullPointerException.class, () -> ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, DB, List.of(), null));
        equal(Set.of(), ScanReport.complete(Verdict.REVIEW, ABC, 3, DB, List.of(listing)).flags, "none unless given");
        equal(Set.of(), ScanReport.incomplete(Reason.CANCELLED, 0, DB).flags, "a stopped scan has none");

        Set<Decision.Flag> given = new HashSet<>(corrected);
        ScanReport report = ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, DB, List.of(), given);
        given.clear();
        equal(corrected, report.flags, "the report keeps its own copy");
        fails(UnsupportedOperationException.class, () -> report.flags.add(Decision.Flag.EXCEPTED));
        that(!report.equals(ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, DB, List.of())),
            "reports that say different things differ");
        equal(report, ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, DB, List.of(), EnumSet.copyOf(corrected)),
            "and reports that say the same are equal");
        equal(report.hashCode(),
            ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, DB, List.of(), EnumSet.copyOf(corrected)).hashCode(),
            "with the same hash code");
    }

    /**
     * Issue 14.6: a source that withdrew its record of a file no longer lists it. The file has no match, and the report
     * says that a record was withdrawn, so that whoever saw the match knows why it is gone.
     */
    public static void testAWithdrawnRecordIsSaidButNotCounted() throws Exception {
        DocumentScan.Lookup withdrawn = digest -> DocumentScan.LookupResult.withdrawn(DB);
        Set<Decision.Flag> said = Set.of(Decision.Flag.WITHDRAWN);
        ScanReport cleared = DocumentScan.run(text("abc"), withdrawn, () -> false, 3);
        equal(Verdict.NO_KNOWN_MATCH, cleared.verdict, "a withdrawn record is no match");
        equal(List.of(), cleared.evidence, "nor evidence");
        equal(said, cleared.flags, "but the report says that it was withdrawn");
        equal(DB, cleared.database, "and names the data that withdrew it");

        ScanReport rule = DocumentScan.run(text("abc"), withdrawn, rules(7, exactRule(ABC, "malware")), () -> false, 3);
        equal(Verdict.REVIEW, rule.verdict, "another source's record of the same file stays");
        that(rule.evidence.size() == 1 && rule.evidence.get(0).source.equals("lab"), "and is the only evidence");
        equal(said, rule.flags, "beside the withdrawn one");

        ScanReport marker = DocumentScan.run(text(MARKER_TEXT), withdrawn, () -> false, 1024);
        equal(Verdict.SELF_TEST, marker.verdict, "a withdrawn listing of the test marker is no disagreement");
        equal(said, marker.flags, "only a withdrawal");
    }

    /** Every source ID the evidence store accepts names its evidence, underscores included. */
    public static void testASourceTheStoreAcceptsGetsItsVerdict() throws Exception {
        DatabaseIdentity db = new DatabaseIdentity("lab_feed.v2", "r1", "2026-10-20T19:19:33Z", 1, 2);
        ScanReport report = DocumentScan.run(text("abc"), digest -> new DocumentScan.LookupResult(true, db), () -> false, 3);
        equal(Verdict.REVIEW, report.verdict, "a listing by that source is a review");
        equal(List.of(new Evidence("lab_feed.v2", ABC, Evidence.EXACT_HASH, "surveillance-associated")), report.evidence,
            "the listing names that source");
        equal(db, report.database, "and the report names its database");
    }

    /** A database whose name is not a plain source ID stamps no verdict, whatever it answers: it fails closed. */
    public static void testADatabaseThatCannotNameItselfGivesNoVerdict() throws Exception {
        for (String name : List.of("", "Echap", "echap feed", "echap\nfeed", "echap\u202e", "-echap", "e".repeat(65))) {
            DatabaseIdentity db = new DatabaseIdentity(name, "r1", "2026-10-20T19:19:33Z", 1, 1);
            for (DocumentScan.LookupResult answer : List.of(new DocumentScan.LookupResult(true, db),
                    new DocumentScan.LookupResult(false, db), DocumentScan.LookupResult.withdrawn(db))) {
                ScanReport report = DocumentScan.run(text("abc"), digest -> answer, () -> false, 3);
                String label = "source " + name.length() + " chars, listed " + answer.listed + ", withdrawn " + answer.withdrawn;
                equal(Reason.DATABASE_UNAVAILABLE, report.reason, "no usable database: " + label);
                equal(Verdict.NONE, report.verdict, "no verdict: " + label);
                equal(null, report.sha256, "no digest without a verdict: " + label);
                equal(null, report.database, "no database claim: " + label);
            }
        }
    }

    public static void testEachFailureHasItsOwnReasonAndNoDigest() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        InputStream stalled = new ByteArrayInputStream(new byte[3]) {
            @Override public int read(byte[] b, int off, int len) { return 0; }
        };
        InputStream broken = new InputStream() {
            @Override public int read() throws IOException { throw new IOException("provider failed"); }
        };
        InputStream revoked = new InputStream() {
            @Override public int read() { throw new SecurityException("grant revoked"); }
        };
        Object[][] cases = {
            {text("abcd"), Reason.OVERSIZE},
            {(DocumentScan.Opener) () -> stalled, Reason.STALLED},
            {(DocumentScan.Opener) () -> broken, Reason.READ_ERROR},
            {(DocumentScan.Opener) () -> revoked, Reason.ACCESS_DENIED},
            {(DocumentScan.Opener) () -> { throw new SecurityException("no grant"); }, Reason.ACCESS_DENIED},
            {(DocumentScan.Opener) () -> { throw new FileNotFoundException("gone"); }, Reason.UNAVAILABLE},
            {(DocumentScan.Opener) () -> null, Reason.UNAVAILABLE},
        };
        for (Object[] item : cases) {
            ScanReport report = run((DocumentScan.Opener) item[0], calls, 3);
            equal(item[1], report.reason, "reason");
            equal(Coverage.INCOMPLETE, report.coverage, "incomplete coverage for " + item[1]);
            equal(Verdict.NONE, report.verdict, "no verdict for " + item[1]);
            equal(null, report.sha256, "no digest for " + item[1]);
        }
        equal(0, calls.get(), "no prefix digest reaches the lookup");
    }

    public static void testCancellationDiscardsFinishedDigest() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        AtomicBoolean cancelled = new AtomicBoolean();
        DocumentScan.Opener cancelsAtEof = () -> new ByteArrayInputStream("abc".getBytes(StandardCharsets.UTF_8)) {
            @Override public synchronized int read(byte[] b, int off, int len) {
                int n = super.read(b, off, len);
                if (n < 0) cancelled.set(true);
                return n;
            }
        };
        ScanReport report = DocumentScan.run(cancelsAtEof, listing(true, calls), cancelled::get, 3);
        equal(Reason.CANCELLED, report.reason, "cancel at EOF");
        equal(null, report.sha256, "cancelled digest discarded");
        equal(0, calls.get(), "cancelled scan never looks up");
        ScanReport early = DocumentScan.run(text("abc"), listing(true, calls), () -> true, 3);
        equal(Reason.CANCELLED, early.reason, "cancel before first read");
    }

    public static void testDatabaseFailureHasNoVerdict() throws Exception {
        DocumentScan.Lookup failing = digest -> { throw new IllegalStateException("checksum mismatch"); };
        ScanReport report = DocumentScan.run(text("abc"), failing, () -> false, 3);
        equal(Reason.DATABASE_UNAVAILABLE, report.reason, "database failure reason");
        equal(Verdict.NONE, report.verdict, "no verdict without a database");
        equal(null, report.sha256, "no digest without a verdict");
        equal(null, report.database, "no database identity when it failed");
    }

    /** An independent lab's review that promotes a record, and the record it confirmed. Synthetic. */
    private static final Review PROMOTES = new Review("lab-reviewer", "independent-lab", "2026-11-30", true);
    private static final Evidence CONFIRMED =
        new Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", "Sends messages without asking.", PROMOTES, true);
    private static final long NOW = 1_800_000_000_000L;

    private static RuleSet rules(long revision, String... rules) throws Exception {
        return RuleSet.parse(("{'format':'ats-rules-v1','revision':" + revision + ",'rules':[" + String.join(",", rules) + "]}")
            .replace('\'', '"').getBytes(StandardCharsets.UTF_8));
    }

    private static String exactRule(String sha256, String category) {
        return "{'id':'lab-77','version':2,'kind':'exact-hash','category':'" + category + "',"
            + "'explanation':'Sends messages without asking.','source':'lab','group':'lab','match':{'sha256':'" + sha256 + "'}}";
    }

    /** Issue 10.4: a rule that matches a file's digest is evidence in its report, which names the rule set checked. */
    public static void testRuleEvidenceReachesTheReport() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        RuleSet set = rules(7, exactRule(ABC, "malware"));
        ScanReport report = DocumentScan.run(text("abc"), listing(false, calls), set, () -> false, 3);
        equal(Verdict.REVIEW, report.verdict, "an unreviewed rule is a review");
        equal(List.of(new Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", "Sends messages without asking.", null,
            false)), report.evidence, "the rule's evidence, with its explanation");
        equal(7L, report.rules, "the report names the rule set it checked");

        ScanReport other = DocumentScan.run(text("abd"), listing(false, calls), set, () -> false, 3);
        equal(Verdict.NO_KNOWN_MATCH, other.verdict, "a rule for another digest does not match");
        equal(7L, other.rules, "but the file was checked against it");
        equal(null, DocumentScan.run(text("abc"), listing(false, calls), () -> false, 3).rules, "no rule set, none checked");
        equal(null, DocumentScan.run(() -> null, listing(false, calls), set, () -> false, 3).rules, "nor by a stopped read");

        String promoted = exactRule(ABC, "malware").replace(",'match'",
            ",'review':{'reviewer':'lab-reviewer','group':'independent-lab','date':'2026-11-30','promotes':true},'match'");
        ScanReport high = DocumentScan.run(text("abc"), listing(true, calls), rules(8, promoted), () -> false, 3);
        equal(Verdict.HIGH_CONFIDENCE, high.verdict, "a rule an independent reviewer promoted");
        equal(List.of(new Evidence("echap", ABC, Evidence.EXACT_HASH, "surveillance-associated"), CONFIRMED), high.evidence,
            "the listing stays evidence, and the rule is what was confirmed");
    }

    /** A whole read can be decided again once the APK's signature verified, as its release. */
    public static void testAReadIsDecidedAgainAsItsRelease() throws Exception {
        Release release = new Release("org.example.harmless", SignerSet.ofDigests(List.of("c".repeat(64))), 5);
        RuleSet set = rules(3, "{'id':'harmless-release','version':1,'kind':'release','category':'pua',"
            + "'explanation':'Shows ads over other apps.','source':'lab','group':'lab',"
            + "'match':{'package':'org.example.harmless','signers':['" + "c".repeat(64) + "']}}");
        DocumentScan.Read read = DocumentScan.read(text("abc"), listing(false, new AtomicInteger()), () -> false, 3);
        equal(null, read.stopped, "the whole file was read");
        equal(ABC, read.sha256, "its digest");
        equal(Verdict.NO_KNOWN_MATCH, read.decide(Facts.of(Subject.file(ABC)), set, NOW).verdict,
            "as a file, a release rule matches nothing");
        ScanReport asRelease = read.decide(Facts.of(Subject.apk(ABC, release)), set, NOW);
        equal(Verdict.REVIEW, asRelease.verdict, "as its verified release, the rule matches");
        equal("harmless-release:v1", asRelease.evidence.get(0).evidenceId, "and is its evidence");
        fails(IllegalArgumentException.class, () -> read.decide(Facts.of(Subject.file("d".repeat(64))), set, NOW));

        DocumentScan.Read stopped = DocumentScan.read(() -> null, listing(false, new AtomicInteger()), () -> false, 3);
        equal(Reason.UNAVAILABLE, stopped.stopped.reason, "a read that stopped keeps its reason");
        fails(IllegalStateException.class, () -> stopped.decide(Facts.of(Subject.file(ABC)), set, NOW));
    }

    /** The repository root, from the root (tools/verify.py) or from engine/ (Gradle). */
    private static Path root() {
        Path dir = Path.of("").toAbsolutePath();
        while (dir != null && !Files.exists(dir.resolve("settings.gradle.kts"))) dir = dir.getParent();
        if (dir == null) throw new IllegalStateException("Run from the repository");
        return dir;
    }

    /** A report as canonical lines, the same as tests/test_reference.py writes them. */
    private static List<String> lines(ScanReport report) {
        List<String> flags = new ArrayList<>();
        for (Decision.Flag flag : report.flags) flags.add(flag.name());
        List<String> lines = new ArrayList<>();
        lines.add(report.verdict + " flags=" + (flags.isEmpty() ? "-" : String.join(",", flags)) + " rules="
            + (report.rules == null ? "-" : report.rules));
        for (Evidence e : report.evidence) {
            Review r = e.review;
            lines.add("evidence " + e.source + " " + e.evidenceId + " " + e.strength + " " + e.category + " review="
                + (r == null ? "-" : r.reviewer + "/" + r.independenceGroup + "/" + r.date + "/" + (r.promotes ? "promotes" : "holds"))
                + " confirmed=" + (e.confirmed ? "yes" : "no") + (e.explanation == null ? "" : " explanation=" + e.explanation));
        }
        return lines;
    }

    /**
     * Issue 10.4: each rule set in tests/decision-vectors has a .txt beside it with cases, a fixture, whether the
     * database lists it and the time, and the report expected for each, written by hand. tools/scan.py is held to
     * the same files, so the host reference decides a file as the engine does.
     */
    public static void testDecisionVectorsGiveTheReferenceScannersReports() throws Exception {
        Path root = root();
        List<Path> vectors = new ArrayList<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(root.resolve("tests/decision-vectors"), "*.json")) {
            for (Path vector : stream) vectors.add(vector);
        }
        vectors.sort(null);
        that(vectors.size() >= 7, "the decision vectors are present");
        int cases = 0;
        for (Path vector : vectors) {
            RuleSet set = RuleSet.parse(Files.readAllBytes(vector));
            Path txt = vector.resolveSibling(vector.getFileName().toString().replaceFirst("[.]json$", ".txt"));
            List<String> expected = null;
            String[] current = null;
            List<String> all = new ArrayList<>(Files.readAllLines(txt, StandardCharsets.US_ASCII));
            all.add("case end");
            for (String line : all) {
                if (line.startsWith("#")) continue;
                if (!line.startsWith("case ")) {
                    expected.add(line);
                    continue;
                }
                if (current != null) {
                    String[] c = current;
                    boolean listed = Map.of("listed", true, "unlisted", false).get(c[2]);
                    DocumentScan.Read read = DocumentScan.read(() -> Files.newInputStream(root.resolve(c[1])),
                        digest -> new DocumentScan.LookupResult(listed, DB), () -> false, DigestScanner.MAX_BYTES);
                    ScanReport report = read.decide(Facts.of(Subject.file(read.sha256)), set, Long.parseLong(c[3]));
                    equal(expected, lines(report), vector.getFileName() + ": " + String.join(" ", c));
                    cases++;
                }
                current = line.split(" ");
                expected = new ArrayList<>();
            }
        }
        that(cases >= 20, "every case was decided: " + cases);
    }

    /** Evidence and reports refuse what the engine never writes: a confirmation without a review that promotes. */
    public static void testConfirmedEvidenceNeedsAReviewThatPromotes() throws Exception {
        Review holds = new Review("lab-reviewer", "independent-lab", "2026-11-30", false);
        fails(IllegalArgumentException.class, () -> new Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", null, null, true));
        fails(IllegalArgumentException.class, () -> new Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", null, holds, true));
        fails(IllegalArgumentException.class, () -> new Evidence("lab", "watch-sms:v1", "permission", "malware", null, PROMOTES, true));
        fails(IllegalArgumentException.class, () -> new Evidence("lab", "adware:v1", Evidence.EXACT_HASH, "pua", null, PROMOTES, true));
        equal(true, new Evidence("lab", "release:v1", "release", "surveillance-associated", null, PROMOTES, true).confirmed,
            "a release labelled surveillance-associated can be confirmed");
        for (String explanation : List.of("", " Padded.", "Padded. ", "Two\nlines.", "Caf" + (char) 0xE9 + ".", "x".repeat(513))) {
            fails(IllegalArgumentException.class,
                () -> new Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", explanation, null, false));
        }
        Evidence unconfirmed = new Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", null, PROMOTES, false);
        Evidence explained = new Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", "Sends messages without asking.",
            PROMOTES, false);
        Evidence bare = new Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware");
        that(!explained.equals(CONFIRMED) && !explained.equals(unconfirmed) && !unconfirmed.equals(bare),
            "what was confirmed, the explanation and the review are each part of the evidence");
        equal(bare, new Evidence("lab", "lab-77:v2", Evidence.EXACT_HASH, "malware", null, null, false), "four fields are the rest absent");
        fails(IllegalArgumentException.class,
            () -> ScanReport.complete(Verdict.HIGH_CONFIDENCE, ABC, 3, DB, List.of(unconfirmed)));
        fails(IllegalArgumentException.class, () -> ScanReport.complete(Verdict.REVIEW, ABC, 3, DB, List.of(CONFIRMED)));
        equal(List.of(CONFIRMED), ScanReport.complete(Verdict.HIGH_CONFIDENCE, ABC, 3, DB, List.of(CONFIRMED)).evidence,
            "high confidence names the evidence a reviewer confirmed");
        for (long revision : new long[] {0, -1, RuleSet.MAX_REVISION + 1}) {
            fails(IllegalArgumentException.class,
                () -> ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, DB, List.of(), Set.of(), revision));
        }
        that(!ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, DB, List.of(), Set.of(), 1L)
            .equals(ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, DB, List.of(), Set.of(), 2L)), "reports of other rules differ");
    }

    public static void testInvariantsRejectContradictoryReports() throws Exception {
        fails(IllegalArgumentException.class, () -> ScanReport.complete(Verdict.NO_KNOWN_MATCH, "abc", 3, DB, java.util.List.of()));
        fails(IllegalArgumentException.class, () -> ScanReport.complete(Verdict.NONE, ABC, 3, DB, java.util.List.of()));
        fails(IllegalArgumentException.class, () -> ScanReport.complete(Verdict.REVIEW, ABC, 3, DB, java.util.List.of()));
        fails(IllegalArgumentException.class, () -> ScanReport.complete(Verdict.NO_KNOWN_MATCH, ABC, 3, null, java.util.List.of()));
        fails(NullPointerException.class, () -> ScanReport.incomplete(null, 0, DB));
        equal(Reason.INTERRUPTED, ScanReport.incomplete(Reason.INTERRUPTED, 0, null).reason, "interrupted is representable");
    }
}
