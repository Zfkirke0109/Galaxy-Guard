package com.zfkirke0109.threatscanner.engine.policy;

import com.zfkirke0109.threatscanner.engine.Check;
import com.zfkirke0109.threatscanner.engine.identity.SignerSet;
import com.zfkirke0109.threatscanner.engine.report.Evidence;
import com.zfkirke0109.threatscanner.engine.report.Verdict;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Issue 10.1: every verdict comes from one decision table (docs/Execution_Plan.md, issue 10). Each test is a row or a
 * guarantee of that table: withdrawals first, a known-good release that sets aside only weaker evidence, disagreements
 * routed to review, high confidence only for reviewed, artifact- or release-specific evidence, and exceptions that
 * never hide evidence. All digests are synthetic.
 */
public final class EvidencePolicyTableTest {
    private EvidencePolicyTableTest() {}

    static final String DIGEST = "a".repeat(64);
    static final String OTHER_DIGEST = "b".repeat(64);
    static final SignerSet SIGNERS = SignerSet.ofDigests(List.of("c".repeat(64)));
    static final SignerSet OTHER_SIGNERS = SignerSet.ofDigests(List.of("d".repeat(64)));
    static final String PACKAGE = "org.example.harmless";
    static final Release RELEASE = new Release(PACKAGE, SIGNERS, 42);
    static final Subject FILE = Subject.file(DIGEST);
    static final Subject APK = Subject.apk(DIGEST, RELEASE);
    static final long NOW = 1_800_000_000_000L;

    /** An independent lab's review that finds the label in scope, redistributable and fit for high confidence. */
    static final Review PROMOTES = new Review("lab-reviewer", "independent-lab", "2026-11-30", true);
    static final Review DOES_NOT_PROMOTE = new Review("lab-reviewer", "independent-lab", "2026-11-30", false);

    static Observation marker() {
        return new Observation(Kind.EXACT_FILE, Category.TEST_MARKER, "project-self-test", "self-test-v1", "project", null);
    }

    static Observation echap() {
        return new Observation(Kind.EXACT_FILE, Category.SURVEILLANCE, "echap", DIGEST, "echap", null);
    }

    static Observation exact(String source, String group, Category category, Review review) {
        return new Observation(Kind.EXACT_FILE, category, source, DIGEST, group, review);
    }

    static Observation rule(Kind kind, Category category, String id, Review review) {
        return new Observation(kind, category, "project-rules", id, "project-rules", review);
    }

    static Observation knownGood() {
        return new Observation(Kind.RELEASE, Category.KNOWN_GOOD, "project-rules", "known-good-harmless", "vetted-releases", null);
    }

    /**
     * Issue 10.4: a high-confidence decision names the evidence whose independent review promoted it, and only that
     * evidence, so that a result can say which category was confirmed. Its report carries each review.
     */
    public static void testHighConfidenceNamesTheEvidenceAReviewerPromoted() {
        Observation lab = exact("lab", "lab-feed", Category.MALWARE, PROMOTES);
        Observation sms = rule(Kind.PERMISSION, Category.MALWARE, "watch-sms:v1", null);
        Decision decision = decide(FILE, lab, echap(), sms);
        verdict(Verdict.HIGH_CONFIDENCE, decision, "an independent review promotes the lab's record");
        Check.equal(List.of(lab), decision.confirmed, "the promoted record is what is confirmed");
        List<Evidence> evidence = decision.reportEvidence();
        Check.equal(List.of("echap", "lab", "project-rules"), evidence.stream().map(e -> e.source).collect(Collectors.toList()),
            "evidence in the table's order");
        Check.equal(List.of(false, true, false), evidence.stream().map(e -> e.confirmed).collect(Collectors.toList()),
            "only the promoted record is confirmed");
        Check.equal(PROMOTES, evidence.get(1).review, "and the report carries its review");

        Decision disputed = decide(FILE, lab, marker());
        verdict(Verdict.REVIEW, disputed, "a disagreement is a review, however the record was reviewed");
        Check.equal(List.of(), disputed.confirmed, "so nothing is confirmed");
        Check.equal(PROMOTES, disputed.reportEvidence().get(0).review, "though the review is still shown");
        Check.that(!disputed.reportEvidence().get(0).confirmed, "as a review that confirmed nothing");

        Decision ownGroup = decide(FILE, exact("lab", "independent-lab", Category.MALWARE, PROMOTES));
        verdict(Verdict.REVIEW, ownGroup, "a review from the record's own group promotes nothing");
        Check.equal(List.of(), ownGroup.confirmed, "and confirms nothing");
    }

    /** Two rules that differ only in their explanations are two pieces of evidence, whatever their order. */
    public static void testObservationsThatDifferOnlyInExplanationAreBothKept() throws Exception {
        Observation first = new Observation(Kind.EXACT_FILE, Category.PUA, "project-rules", "adware:v1", "project-rules", null,
            "Shows ads over other apps.");
        Observation second = new Observation(Kind.EXACT_FILE, Category.PUA, "project-rules", "adware:v1", "project-rules", null,
            "Shows ads on the lock screen.");
        Decision forward = decide(FILE, first, second);
        Check.equal(2, forward.evidence.size(), "both are kept");
        Check.equal(forward, decide(FILE, second, first), "in the same order either way");
        Check.that(!first.equals(second) && !first.equals(rule(Kind.EXACT_FILE, Category.PUA, "adware:v1", null)),
            "an explanation is part of the observation");
        for (String explanation : List.of("", " Padded.", "Two\nlines.", "x".repeat(513))) {
            Check.fails(IllegalArgumentException.class, () -> new Observation(Kind.EXACT_FILE, Category.PUA, "project-rules",
                "adware:v1", "project-rules", null, explanation));
        }
    }

    static Decision decide(Subject subject, Observation... observations) {
        return EvidencePolicy.decide(subject, List.of(observations), Set.of(), List.of(), NOW);
    }

    static void verdict(Verdict expected, Decision decision, String what) {
        Check.equal(expected, decision.verdict, what);
    }

    // Steps 4 and 6: no evidence, the marker alone, and a plain source listing.

    public static void testNothingMatchedIsNoKnownMatch() {
        Decision decision = decide(FILE);
        verdict(Verdict.NO_KNOWN_MATCH, decision, "nothing matched");
        Check.equal(List.of(), decision.evidence, "no evidence");
        Check.equal(Set.of(), decision.flags, "no flags");
    }

    public static void testTheProjectMarkerAloneIsSelfTest() {
        Decision decision = decide(FILE, marker());
        verdict(Verdict.SELF_TEST, decision, "the marker");
        Check.equal(List.of(marker()), decision.evidence, "the marker is the evidence");
        Check.equal(List.of(new Evidence("project-self-test", "self-test-v1", "exact-hash", "test-marker")),
            decision.reportEvidence(), "the report's evidence is unchanged from issue 02");
    }

    public static void testASourceListingIsReview() {
        Decision decision = decide(FILE, echap());
        verdict(Verdict.REVIEW, decision, "an Échap listing");
        Check.equal(List.of(new Evidence("echap", DIGEST, "exact-hash", "surveillance-associated")),
            decision.reportEvidence(), "the report's evidence is unchanged from issue 02");
        Check.equal(Set.of(), decision.flags, "no flags");
    }

    // Step 5: strong evidence.

    public static void testStrongReviewedExactEvidenceIsHighConfidence() {
        verdict(Verdict.HIGH_CONFIDENCE, decide(FILE, exact("lab-feed", "lab-feed", Category.MALWARE, PROMOTES)),
            "reviewed malware");
        verdict(Verdict.HIGH_CONFIDENCE, decide(FILE, exact("lab-feed", "lab-feed", Category.SURVEILLANCE, PROMOTES)),
            "reviewed surveillance app");
    }

    public static void testAReviewThatDoesNotPromoteStaysReview() {
        verdict(Verdict.REVIEW, decide(FILE, exact("lab-feed", "lab-feed", Category.MALWARE, DOES_NOT_PROMOTE)),
            "a review that keeps the label at review");
        verdict(Verdict.REVIEW, decide(FILE, exact("lab-feed", "lab-feed", Category.MALWARE, null)), "no review");
    }

    public static void testPotentiallyUnwantedNeverReachesHighConfidence() {
        verdict(Verdict.REVIEW, decide(FILE, exact("lab-feed", "lab-feed", Category.PUA, PROMOTES)), "reviewed PUA");
    }

    public static void testAPromotedReleaseRuleIsHighConfidence() {
        verdict(Verdict.HIGH_CONFIDENCE, decide(APK, rule(Kind.RELEASE, Category.MALWARE, "release-rule", PROMOTES)),
            "a release rule that passed the gates");
        verdict(Verdict.REVIEW, decide(APK, rule(Kind.RELEASE, Category.MALWARE, "release-rule", null)),
            "a release rule by default");
    }

    public static void testALonePermissionNeverReachesHighConfidence() {
        for (Kind kind : List.of(Kind.SIGNER, Kind.PACKAGE_NAME, Kind.PERMISSION, Kind.MANIFEST)) {
            verdict(Verdict.REVIEW, decide(APK, rule(kind, Category.MALWARE, "weak-rule", PROMOTES)),
                kind + " alone, whatever its review says");
        }
    }

    public static void testACopiedNameNeverReachesHighConfidence() {
        // Another publisher's app that uses the name of a known one: only the name matched, not the signers.
        Subject copy = Subject.apk(DIGEST, new Release(PACKAGE, OTHER_SIGNERS, 42));
        Decision decision = decide(copy, rule(Kind.PACKAGE_NAME, Category.SURVEILLANCE, "name-rule", PROMOTES));
        verdict(Verdict.REVIEW, decision, "a name is a review signal");
        Check.equal(Set.of(), decision.flags, "no flags");
    }

    public static void testADuplicatedUpstreamReportIsNotIndependent() {
        Review sameGroup = new Review("mirror-reviewer", "echap", "2026-11-30", true);
        verdict(Verdict.REVIEW,
            decide(FILE, echap(), exact("echap-mirror", "echap", Category.SURVEILLANCE, sameGroup)),
            "a copy of the same upstream report, reviewed inside its own group");
        verdict(Verdict.REVIEW, decide(FILE, exact("lab-feed", "independent-lab", Category.MALWARE, PROMOTES)),
            "a source that reviews itself");
    }

    // Step 1: withdrawals.

    public static void testWithdrawalsComeFirst() {
        Decision decision = EvidencePolicy.decide(FILE, List.of(echap()), Set.of(new Withdrawal("echap", DIGEST)),
            List.of(), NOW);
        verdict(Verdict.NO_KNOWN_MATCH, decision, "a withdrawn listing");
        Check.equal(EnumSet.of(Decision.Flag.WITHDRAWN), decision.flags, "the decision says a record was withdrawn");
        Observation strong = exact("lab-feed", "lab-feed", Category.MALWARE, PROMOTES);
        verdict(Verdict.NO_KNOWN_MATCH, EvidencePolicy.decide(FILE, List.of(strong),
            Set.of(new Withdrawal("lab-feed", DIGEST)), List.of(), NOW), "a withdrawn record cannot promote");
    }

    public static void testAWithdrawalRemovesOnlyItsRecord() {
        Observation lab = exact("lab-feed", "lab-feed", Category.MALWARE, null);
        Decision decision = EvidencePolicy.decide(FILE, List.of(echap(), lab), Set.of(new Withdrawal("echap", DIGEST)),
            List.of(), NOW);
        verdict(Verdict.REVIEW, decision, "another source's record for the same file stays");
        Check.equal(List.of(lab), decision.evidence, "only the withdrawn record is gone");
        verdict(Verdict.REVIEW, EvidencePolicy.decide(FILE, List.of(echap()),
            Set.of(new Withdrawal("echap", OTHER_DIGEST), new Withdrawal("lab-feed", DIGEST)), List.of(), NOW),
            "withdrawals of other records");
    }

    // Steps 2 and 3: a known-good release and its scope.

    public static void testAKnownGoodReleaseSetsAsideOnlyWeakerEvidence() {
        Observation permission = rule(Kind.PERMISSION, Category.PUA, "sms-permission", null);
        Observation name = rule(Kind.PACKAGE_NAME, Category.SURVEILLANCE, "name-rule", null);
        Decision decision = decide(APK, knownGood(), permission, name);
        verdict(Verdict.NO_KNOWN_MATCH, decision, "a vetted release with sensitive permissions");
        Check.equal(List.of(), decision.evidence, "nothing is left as evidence");
        Check.equal(Set.of(permission, name), Set.copyOf(decision.setAside), "both signals are set aside, not lost");
        Check.equal(EnumSet.of(Decision.Flag.SET_ASIDE), decision.flags, "the decision says so");
    }

    public static void testAKnownGoodReleaseCannotEraseAnExactFile() {
        Decision decision = decide(APK, knownGood(), echap());
        verdict(Verdict.REVIEW, decision, "a listed file of a vetted release");
        Check.equal(EnumSet.of(Decision.Flag.DISAGREEMENT), decision.flags, "the sources disagree");
        Check.equal(List.of(echap(), knownGood()), decision.evidence, "both sides are shown, the threat first");
        verdict(Verdict.REVIEW,
            decide(APK, knownGood(), exact("lab-feed", "lab-feed", Category.MALWARE, PROMOTES)),
            "even reviewed malware becomes a review when a vetted release disagrees");
    }

    public static void testAKnownGoodReleaseDisagreesWithAReleaseRule() {
        Decision decision = decide(APK, knownGood(), rule(Kind.RELEASE, Category.MALWARE, "release-rule", PROMOTES));
        verdict(Verdict.REVIEW, decision, "two release-level claims that disagree");
        Check.equal(EnumSet.of(Decision.Flag.DISAGREEMENT), decision.flags, "a disagreement");
    }

    public static void testKnownGoodIsOnlyEverARelease() throws Exception {
        for (Kind kind : List.of(Kind.EXACT_FILE, Kind.SIGNER, Kind.PACKAGE_NAME, Kind.PERMISSION, Kind.MANIFEST)) {
            Check.fails(IllegalArgumentException.class,
                () -> new Observation(kind, Category.KNOWN_GOOD, "project-rules", "known-good", "vetted-releases", null));
        }
        Check.fails(IllegalArgumentException.class,
            () -> new Observation(Kind.RELEASE, Category.TEST_MARKER, "project-self-test", "self-test-v1", "project", null));
    }

    public static void testTheMarkerWithThreatEvidenceIsADisagreement() {
        Decision decision = decide(FILE, marker(), echap());
        verdict(Verdict.REVIEW, decision, "threat evidence outranks the marker");
        Check.equal(EnumSet.of(Decision.Flag.DISAGREEMENT), decision.flags, "the sources disagree");
        Check.equal(List.of(echap(), marker()), decision.evidence, "both are shown, the threat first");
    }

    public static void testConflictingCategoriesAreADisagreement() {
        Observation pua = exact("adware-feed", "adware-feed", Category.PUA, null);
        Observation malware = exact("lab-feed", "lab-feed", Category.MALWARE, PROMOTES);
        Decision decision = decide(FILE, pua, malware);
        verdict(Verdict.REVIEW, decision, "unwanted or malicious: a person decides");
        Check.equal(EnumSet.of(Decision.Flag.DISAGREEMENT), decision.flags, "the labels disagree");
        Decision agree = decide(FILE, echap(), malware);
        verdict(Verdict.HIGH_CONFIDENCE, agree, "surveillance and malware labels agree that the file is harmful");
        Check.equal(Set.of(), agree.flags, "no disagreement");
        Decision weak = decide(APK, rule(Kind.PERMISSION, Category.PUA, "sms-permission", null), malware);
        verdict(Verdict.HIGH_CONFIDENCE, weak, "a weak signal's label is not a disagreement about the file");
        Check.equal(Set.of(), weak.flags, "no disagreement");
    }

    // Exceptions ("exclusions"): they mark a decision and never hide its evidence.

    public static void testAnExceptionForTheExactFileMarksTheDecision() {
        Decision decision = EvidencePolicy.decide(FILE, List.of(echap()), Set.of(),
            List.of(LocalException.exactFile(DIGEST, null)), NOW);
        verdict(Verdict.REVIEW, decision, "the verdict stays");
        Check.equal(List.of(echap()), decision.evidence, "the evidence stays");
        Check.equal(EnumSet.of(Decision.Flag.EXCEPTED), decision.flags, "the user's exception is noted");
    }

    public static void testAnExpiredExceptionDoesNothing() {
        Decision expired = EvidencePolicy.decide(FILE, List.of(echap()), Set.of(),
            List.of(LocalException.exactFile(DIGEST, NOW)), NOW);
        Check.equal(Set.of(), expired.flags, "an exception ends at its expiry");
        Decision current = EvidencePolicy.decide(FILE, List.of(echap()), Set.of(),
            List.of(LocalException.exactFile(DIGEST, NOW + 1)), NOW);
        Check.equal(EnumSet.of(Decision.Flag.EXCEPTED), current.flags, "an exception holds until then");
    }

    public static void testAReleaseExceptionNeverCoversAnExactFile() {
        LocalException release = LocalException.release(new ReleaseScope(PACKAGE, SIGNERS, 40L, 50L), null);
        Check.equal(Set.of(), EvidencePolicy.decide(APK, List.of(echap()), Set.of(), List.of(release), NOW).flags,
            "a release exception against an exact file");
        Observation releaseRule = rule(Kind.RELEASE, Category.PUA, "release-rule", null);
        Check.equal(EnumSet.of(Decision.Flag.EXCEPTED),
            EvidencePolicy.decide(APK, List.of(releaseRule), Set.of(), List.of(release), NOW).flags,
            "a release exception against release evidence");
        Check.that(!EvidencePolicy.decide(APK, List.of(releaseRule, echap()), Set.of(), List.of(release), NOW).flags
            .contains(Decision.Flag.EXCEPTED), "an exception must cover all of the evidence");
    }

    public static void testAReleaseExceptionNeedsTheSameRelease() {
        Observation releaseRule = rule(Kind.RELEASE, Category.PUA, "release-rule", null);
        List<ReleaseScope> others = List.of(
            new ReleaseScope(PACKAGE, OTHER_SIGNERS, null, null),
            new ReleaseScope("org.example.other", SIGNERS, null, null),
            new ReleaseScope(PACKAGE, SIGNERS, 43L, null),
            new ReleaseScope(PACKAGE, SIGNERS, null, 41L));
        for (ReleaseScope scope : others) {
            Check.equal(Set.of(), EvidencePolicy.decide(APK, List.of(releaseRule), Set.of(),
                List.of(LocalException.release(scope, null)), NOW).flags, "out of scope: " + scope);
        }
        Check.equal(EnumSet.of(Decision.Flag.EXCEPTED), EvidencePolicy.decide(APK, List.of(releaseRule), Set.of(),
            List.of(LocalException.release(new ReleaseScope(PACKAGE, SIGNERS, 42L, 42L), null)), NOW).flags,
            "exactly this version");
        Observation name = rule(Kind.PACKAGE_NAME, Category.PUA, "name-rule", null);
        Check.equal(Set.of(), EvidencePolicy.decide(FILE, List.of(name), Set.of(),
            List.of(LocalException.release(new ReleaseScope(PACKAGE, SIGNERS, null, null), null)), NOW).flags,
            "a file without a verified release is no release");
    }

    public static void testAnExceptionForAnotherFileDoesNothing() {
        Check.equal(Set.of(), EvidencePolicy.decide(FILE, List.of(echap()), Set.of(),
            List.of(LocalException.exactFile(OTHER_DIGEST, null)), NOW).flags, "another file's exception");
    }

    // Inputs are data: checked when they are made.

    public static void testReleaseEvidenceNeedsAVerifiedRelease() throws Exception {
        Check.fails(IllegalArgumentException.class,
            () -> decide(FILE, rule(Kind.RELEASE, Category.MALWARE, "release-rule", null)));
        Check.fails(IllegalArgumentException.class, () -> decide(FILE, knownGood()));
    }

    public static void testIdentifiersAreCheckedData() throws Exception {
        for (String bad : List.of("", "Echap", "echap feed", "echap\nfeed", "-echap", "e".repeat(65))) {
            Check.fails(IllegalArgumentException.class,
                () -> new Observation(Kind.EXACT_FILE, Category.MALWARE, bad, DIGEST, "lab-feed", null));
            Check.fails(IllegalArgumentException.class,
                () -> new Observation(Kind.EXACT_FILE, Category.MALWARE, "lab-feed", DIGEST, bad, null));
        }
        for (String bad : List.of("", "rule id", "rule\u202eid", "x".repeat(129))) {
            Check.fails(IllegalArgumentException.class,
                () -> new Observation(Kind.EXACT_FILE, Category.MALWARE, "lab-feed", bad, "lab-feed", null));
        }
        Check.fails(IllegalArgumentException.class, () -> new Review("lab-reviewer", "independent-lab", "30/11/2026", true));
        Check.fails(IllegalArgumentException.class, () -> new Review("", "independent-lab", "2026-11-30", true));
        Check.fails(IllegalArgumentException.class, () -> Subject.file("A".repeat(64)));
        Check.fails(IllegalArgumentException.class, () -> new Release("org.example harmless", SIGNERS, 1));
        Check.fails(IllegalArgumentException.class, () -> new ReleaseScope(PACKAGE, SIGNERS, 5L, 4L));
    }

    /** Names follow the evidence store's source IDs ({@code GenerationImporter}): underscores and dots are allowed. */
    public static void testNamesFollowTheEvidenceStore() throws Exception {
        Observation o = new Observation(Kind.EXACT_FILE, Category.MALWARE, "lab_feed.v2", DIGEST, "lab_feed.v2", null);
        Check.equal("lab_feed.v2", o.toEvidence().source, "a store source ID is a source name");
        Check.equal("e".repeat(64), new Review("e".repeat(64), "lab_feed", "2026-11-30", true).reviewer,
            "64 characters is the longest name");
        Check.fails(IllegalArgumentException.class,
            () -> new Observation(Kind.EXACT_FILE, Category.MALWARE, "_lab", DIGEST, "lab-feed", null));
    }

    public static void testWireNamesAreStable() throws Exception {
        Check.equal(List.of("test-marker", "known-good", "surveillance-associated", "pua", "malware"),
            names(Category.values()), "category names");
        Check.equal(List.of("exact-hash", "release", "signer", "package-name", "permission", "manifest"),
            strengths(Kind.values()), "strength names");
        Check.equal(Category.PUA, Category.of("pua"), "a category by name");
        Check.fails(IllegalArgumentException.class, () -> Category.of("PUA"));
        Check.equal(Kind.RELEASE, Kind.of("release"), "a kind by name");
        Check.fails(IllegalArgumentException.class, () -> Kind.of("exact hash"));
    }

    public static void testTheDecisionDoesNotDependOnInputOrder() {
        List<Observation> inputs = new ArrayList<>(List.of(echap(), exact("lab-feed", "lab-feed", Category.MALWARE, null),
            rule(Kind.PERMISSION, Category.PUA, "sms-permission", null), marker()));
        Decision first = EvidencePolicy.decide(APK, inputs, Set.of(), List.of(), NOW);
        Collections.reverse(inputs);
        Check.equal(first, EvidencePolicy.decide(APK, inputs, Set.of(), List.of(), NOW), "the same decision");
        Check.equal(Kind.EXACT_FILE, first.evidence.get(0).kind, "the strongest evidence comes first");
    }

    /** Two rules of one source are two pieces of evidence, listed by ID whatever the input order. */
    public static void testEachRecordIsItsOwnEvidence() {
        Observation first = rule(Kind.PERMISSION, Category.PUA, "pua-sms-a", null);
        Observation second = rule(Kind.PERMISSION, Category.PUA, "pua-sms-b", null);
        Check.equal(List.of(first, second), decide(APK, second, first).evidence, "both rules, by ID");
        Check.equal(List.of(first, second), decide(APK, first, second).evidence, "in either input order");
    }

    static List<String> names(Category[] categories) {
        List<String> names = new ArrayList<>();
        for (Category category : categories) names.add(category.wire);
        return names;
    }

    static List<String> strengths(Kind[] kinds) {
        List<String> names = new ArrayList<>();
        for (Kind kind : kinds) names.add(kind.strength);
        return names;
    }
}
