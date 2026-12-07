package com.zfkirke0109.threatscanner.engine.rules;

import com.zfkirke0109.threatscanner.engine.Check;
import com.zfkirke0109.threatscanner.engine.identity.SignerSet;
import com.zfkirke0109.threatscanner.engine.policy.Category;
import com.zfkirke0109.threatscanner.engine.policy.Decision;
import com.zfkirke0109.threatscanner.engine.policy.EvidencePolicy;
import com.zfkirke0109.threatscanner.engine.policy.Kind;
import com.zfkirke0109.threatscanner.engine.policy.Observation;
import com.zfkirke0109.threatscanner.engine.policy.Release;
import com.zfkirke0109.threatscanner.engine.policy.Review;
import com.zfkirke0109.threatscanner.engine.policy.Subject;
import com.zfkirke0109.threatscanner.engine.report.Verdict;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * Issue 10.2: the rule set's strict, bounded reader and the allowlisted interpreter. The shared vectors in
 * {@code tests/rule-vectors} hold tools/check_rules.py to the same answers.
 */
public final class RuleSetTest {
    static final String A = "a".repeat(64);
    static final String B = "b".repeat(64);
    static final String C = "c".repeat(64);
    static final String D = "d".repeat(64);
    static final String PACKAGE = "org.example.harmless";
    /** 2027-01-15T08:00:00Z. */
    static final long NOW = 1_800_000_000_000L;
    /** 2027-01-15T00:00:00Z. */
    static final long JAN_15 = 1_799_971_200_000L;

    static final Release RELEASE = new Release(PACKAGE, SignerSet.ofDigests(List.of(C)), 5);
    static final Subject APK = Subject.apk(A, RELEASE);
    static final Subject FILE = Subject.file(A);
    static final String READ_SMS = "android.permission.READ_SMS";

    /** The repository root, from the root (tools/verify.py) or from engine/ (Gradle). */
    static Path root() {
        Path dir = Path.of("").toAbsolutePath();
        while (dir != null && !Files.exists(dir.resolve("settings.gradle.kts"))) dir = dir.getParent();
        if (dir == null) throw new IllegalStateException("Run from the repository");
        return dir;
    }

    /** JSON written with single quotes, for readable tests. */
    static byte[] json(String singleQuoted) { return singleQuoted.replace('\'', '"').getBytes(StandardCharsets.UTF_8); }

    static String rule(String id, String kind, String category, String match, String extra) {
        return "{'id':'" + id + "','version':1,'kind':'" + kind + "','category':'" + category
            + "','explanation':'An example rule for this test.','source':'project-rules','group':'project-rules'"
            + extra + ",'match':" + match + "}";
    }

    static String rule(String kind, String category, String match) { return rule("example-rule", kind, category, match, ""); }

    static String document(String... rules) {
        return "{'format':'ats-rules-v1','revision':1,'rules':[" + String.join(",", rules) + "]}";
    }

    static RuleSet read(String... rules) throws RuleFormatException { return RuleSet.parse(json(document(rules))); }

    /** The vectors in a folder: .json, or .bin for bytes no text file in the repository may hold. */
    static List<Path> vectors(String folder) throws IOException {
        List<Path> files = new ArrayList<>();
        try (DirectoryStream<Path> stream =
                 Files.newDirectoryStream(root().resolve("tests/rule-vectors").resolve(folder), "*.{json,bin}")) {
            for (Path file : stream) files.add(file);
        }
        files.sort(null);
        return files;
    }

    /** The .txt beside a vector: the summary lines of a valid set, or the message refusing an invalid one. */
    static List<String> expected(Path vector) throws IOException {
        Path txt = vector.resolveSibling(vector.getFileName().toString().replaceFirst("[.](json|bin)$", ".txt"));
        return Files.readAllLines(txt, StandardCharsets.US_ASCII);
    }

    public static void testTheShippedRuleSetIsValidAndEmpty() throws Exception {
        RuleSet shipped = RuleSet.parse(Files.readAllBytes(root().resolve("rules/rules.json")));
        Check.equal(List.of(), shipped.rules, "no reviewed production rules exist yet");
        Check.that(shipped.revision >= 1, "the shipped set has a revision");
    }

    public static void testValidVectorsReadAsExpected() throws Exception {
        List<Path> files = vectors("valid");
        Check.that(files.size() >= 4, "the valid vectors are present");
        for (Path file : files) {
            RuleSet set = RuleSet.parse(Files.readAllBytes(file));
            List<String> lines = new ArrayList<>();
            for (Rule rule : set.rules) lines.add(rule.summary());
            Check.equal(expected(file), lines, "summary of " + file.getFileName());
        }
    }

    /** Each invalid vector has its message in a .txt beside it, which tools/check_rules.py must give as well. */
    public static void testInvalidVectorsAreRefusedForTheirReasons() throws Exception {
        List<Path> files = vectors("invalid");
        Check.that(files.size() >= 100, "the invalid vectors are present");
        for (Path file : files) {
            byte[] data = Files.readAllBytes(file);
            RuleFormatException refused = Check.fails(RuleFormatException.class, () -> RuleSet.parse(data));
            Check.equal(expected(file), List.of(refused.getMessage()), "reason for " + file.getFileName());
        }
    }

    /** With several fields missing, the first in the format's own order is named, on every run and in both readers. */
    public static void testAMissingFieldIsNamedInTheFormatsOrder() throws Exception {
        Check.equal("the rule set: format is missing",
            Check.fails(RuleFormatException.class, () -> RuleSet.parse(json("{}"))).getMessage(), "top level");
        Check.equal("rules[0]: id is missing",
            Check.fails(RuleFormatException.class, () -> read("{}")).getMessage(), "rule");
        Check.equal("rules[0].review: reviewer is missing",
            Check.fails(RuleFormatException.class,
                () -> read(rule("example-rule", "exact-hash", "malware", "{'sha256':'" + A + "'}", ",'review':{}"))).getMessage(),
            "review");
        Check.equal("rules[0].match: package is missing",
            Check.fails(RuleFormatException.class, () -> read(rule("release", "malware", "{}"))).getMessage(), "release");
    }

    public static void testARuleSetIsAtMostOneMebibyte() throws Exception {
        String empty = document().replace('\'', '"');
        byte[] atLimit = (empty + " ".repeat(RuleSet.MAX_BYTES - empty.length())).getBytes(StandardCharsets.US_ASCII);
        Check.equal(RuleSet.MAX_BYTES, atLimit.length, "padded to the limit");
        Check.equal(List.of(), RuleSet.parse(atLimit).rules, "a set at the limit is read");
        byte[] over = Arrays.copyOf(atLimit, atLimit.length + 1);
        over[over.length - 1] = ' ';
        Check.fails(RuleFormatException.class, () -> RuleSet.parse(over));
        Check.equal(1 << 20, RuleSet.MAX_BYTES, "1 MiB");
    }

    public static void testARuleSetHoldsAtMost2000Rules() throws Exception {
        List<String> rules = new ArrayList<>();
        for (int i = 0; i < RuleSet.MAX_RULES; i++) rules.add(rule("rule-" + i, "permission", "pua", "{'permission':'" + READ_SMS + "'}", ""));
        Check.equal(2000, read(rules.toArray(new String[0])).rules.size(), "2,000 rules are read");
        rules.add(rule("rule-2000", "permission", "pua", "{'permission':'" + READ_SMS + "'}", ""));
        Check.fails(RuleFormatException.class, () -> read(rules.toArray(new String[0])));
    }

    /** Nesting stops at the limit, long before the reader's stack could. */
    public static void testDeepNestingIsRefusedWithoutRecursingIntoIt() throws Exception {
        Check.fails(RuleFormatException.class, () -> RuleSet.parse("[".repeat(1_000_000).getBytes(StandardCharsets.US_ASCII)));
        Check.fails(RuleFormatException.class,
            () -> RuleSet.parse(json("{'format':'ats-rules-v1','revision':1,'rules':[],'x':" + "[".repeat(20) + "]".repeat(20) + "}")));
    }

    public static void testTheTextIsStrictJson() throws Exception {
        byte[] good = json(document());
        Check.equal(List.of(), RuleSet.parse(good).rules, "the template is valid");
        byte[] bom = new byte[good.length + 3];
        bom[0] = (byte) 0xEF;
        bom[1] = (byte) 0xBB;
        bom[2] = (byte) 0xBF;
        System.arraycopy(good, 0, bom, 3, good.length);
        Check.fails(RuleFormatException.class, () -> RuleSet.parse(bom));
        // C1 BF, an overlong two-byte encoding of U+007F. A lenient decoder would pass on a replacement character, so the
        // error must be the decoder's own.
        byte[] template = json("{'format':'ats-rules-v1_','revision':1,'rules':[]}");
        int at = new String(template, StandardCharsets.US_ASCII).indexOf('_');
        byte[] broken = Arrays.copyOf(template, template.length + 1);
        System.arraycopy(template, at + 1, broken, at + 2, template.length - at - 1);
        broken[at] = (byte) 0xC1;
        broken[at + 1] = (byte) 0xBF;
        RuleFormatException notUtf8 = Check.fails(RuleFormatException.class, () -> RuleSet.parse(broken));
        Check.that(notUtf8.getMessage().contains("UTF-8"), "refused as text that is not UTF-8: " + notUtf8.getMessage());
        String backslash = String.valueOf((char) 92);
        for (String bad : List.of(
                "{'format':'ats-rules-v1','format':'ats-rules-v1','revision':1,'rules':[]}",
                "{'format':'ats-rules-v1','revision':1,'rules':[]} {}",
                "{'format':'ats-rules-v1','revision':1.5,'rules':[]}",
                "{'format':'ats-rules-v1','revision':1E2,'rules':[]}",
                "{'format':'ats-rules-v1','revision':-1,'rules':[]}",
                "{'format':'ats-rules-v1','revision':00,'rules':[]}",
                "{'format':'ats-rules-v1','revision':null,'rules':[]}",
                "{'format':'ats-rules-v1','revision':true,'rules':[]}",
                "{'format':'ats-rules-v1','revision':99999999999999999999,'rules':[]}",
                "{'format':'ats-rules-v1','revision':1,'rules':[],}",
                "{'format':'ats-rules-v1' 'revision':1,'rules':[]}",
                "{'format':'ats-rules-v1','revision':1,'rules':[]",
                "{'format':'ats-" + backslash + "ud800rules-v1','revision':1,'rules':[]}",
                "{'format':'ats-" + backslash + "qrules-v1','revision':1,'rules':[]}",
                "{'format':'ats-rules-v1" + (char) 9 + "','revision':1,'rules':[]}",
                "{'format':'ats-rules-v1','revision':1,'rules':[]}" + (char) 0,
                "{'format':'ats-rules-v1','revision':1,'rules':[]}" + (char) 11,
                "")) {
            Check.fails(RuleFormatException.class, () -> RuleSet.parse(json(bad)));
        }
        Check.equal(List.of(), RuleSet.parse(json(" " + (char) 9 + (char) 10 + (char) 13
            + "{ 'format' : 'ats-rules-v1' , 'revision' : 1 , 'rules' : [ ] }" + (char) 10)).rules, "JSON whitespace");
        String escaped = "{'format':'ats-" + backslash + "u0072ules-v1','revision':1,'rules':[]}";
        Check.equal(List.of(), RuleSet.parse(json(escaped)).rules, "an escape is read as the character it names");
    }

    /** An error names where the problem is, never the offending text, which is data. */
    public static void testErrorsNameThePathNotTheValue() throws Exception {
        RuleFormatException error = Check.fails(RuleFormatException.class,
            () -> read(rule("permission", "pua", "{'permission':'" + READ_SMS + "'}"),
                rule("second", "exact-hash", "pua", "{'sha256':'zzzz-not-a-digest'}", "")));
        Check.that(error.getMessage().contains("rules[1].match.sha256"), "names the field: " + error.getMessage());
        Check.that(!error.getMessage().contains("zzzz"), "leaves the value out: " + error.getMessage());
    }

    public static void testEachKindMatchesOnlyItsFacts() throws Exception {
        Facts everything = Facts.of(APK, Set.of(READ_SMS), Set.of(ManifestSignal.ACCESSIBILITY_SERVICE));
        Object[][] cases = {
            {rule("exact-hash", "malware", "{'sha256':'" + A + "'}"), true},
            {rule("exact-hash", "malware", "{'sha256':'" + B + "'}"), false},
            {rule("release", "malware", "{'package':'" + PACKAGE + "','signers':['" + C + "']}"), true},
            {rule("release", "malware", "{'package':'" + PACKAGE + "','signers':['" + C + "'],'min_version':5,'max_version':5}"), true},
            {rule("release", "malware", "{'package':'" + PACKAGE + "','signers':['" + C + "'],'min_version':6}"), false},
            {rule("release", "malware", "{'package':'" + PACKAGE + "','signers':['" + C + "'],'max_version':4}"), false},
            {rule("release", "malware", "{'package':'" + PACKAGE + "','signers':['" + C + "','" + D + "']}"), false},
            {rule("release", "malware", "{'package':'" + PACKAGE + "','signers':['" + D + "']}"), false},
            {rule("release", "malware", "{'package':'org.example.other','signers':['" + C + "']}"), false},
            {rule("signer", "pua", "{'certificate':'" + C + "'}"), true},
            {rule("signer", "pua", "{'certificate':'" + D + "'}"), false},
            {rule("package-name", "pua", "{'package':'" + PACKAGE + "'}"), true},
            {rule("package-name", "pua", "{'package':'org.example.other'}"), false},
            {rule("permission", "pua", "{'permission':'" + READ_SMS + "'}"), true},
            {rule("permission", "pua", "{'permission':'android.permission.CAMERA'}"), false},
            {rule("manifest", "pua", "{'signal':'accessibility-service'}"), true},
            {rule("manifest", "pua", "{'signal':'device-admin'}"), false},
        };
        for (Object[] item : cases) {
            RuleSet set = read((String) item[0]);
            Check.equal(item[1], set.match(everything, NOW).size() == 1, "match: " + item[0]);
        }
    }

    /** What was not checked matches nothing: no release without a verified signature, no unread permissions. */
    public static void testFactsThatWereNotCheckedMatchNothing() throws Exception {
        RuleSet set = read(
            rule("release", "release", "malware", "{'package':'" + PACKAGE + "','signers':['" + C + "']}", ""),
            rule("signer", "signer", "pua", "{'certificate':'" + C + "'}", ""),
            rule("name", "package-name", "pua", "{'package':'" + PACKAGE + "'}", ""),
            rule("permission", "permission", "pua", "{'permission':'" + READ_SMS + "'}", ""),
            rule("manifest", "manifest", "pua", "{'signal':'accessibility-service'}", ""),
            rule("file", "exact-hash", "pua", "{'sha256':'" + A + "'}", ""));
        List<String> ids = new ArrayList<>();
        for (Observation o : set.match(Facts.of(FILE), NOW)) ids.add(o.evidenceId);
        Check.equal(List.of("file:v1"), ids, "a file that is not a verified APK matches its digest only");
        ids.clear();
        for (Observation o : set.match(Facts.of(APK), NOW)) ids.add(o.evidenceId);
        Check.equal(List.of("release:v1", "signer:v1", "name:v1", "file:v1"), ids,
            "unread permissions and manifest match nothing");
        ids.clear();
        for (Observation o : set.match(Facts.of(APK, Set.of(), Set.of()), NOW)) ids.add(o.evidenceId);
        Check.equal(List.of("release:v1", "signer:v1", "name:v1", "file:v1"), ids, "none declared, none matched");
    }

    public static void testAnExpiredRuleMatchesNothing() throws Exception {
        RuleSet set = read(rule("ends", "permission", "pua", "{'permission':'" + READ_SMS + "'}", ",'expires':'2027-01-15'"));
        Facts facts = Facts.of(APK, Set.of(READ_SMS), Set.of());
        Check.equal(1, set.match(facts, JAN_15 - 1).size(), "matches until the day it expires");
        Check.equal(0, set.match(facts, JAN_15).size(), "expires at the start of that day, UTC");
        Check.equal(0, set.match(facts, NOW).size(), "and stays expired");
    }

    public static void testRulesBecomeObservationsOfTheirOwn() throws Exception {
        String review = ",'review':{'reviewer':'example-reviewer','group':'independent-lab','date':'2026-11-30','promotes':true}";
        RuleSet set = RuleSet.parse(json("{'format':'ats-rules-v1','revision':4,'rules':["
            + "{'id':'example-rule','version':3,'kind':'release','category':'malware','explanation':'An example rule.',"
            + "'source':'lab-feed','group':'lab_feed'" + review + ",'match':{'package':'" + PACKAGE + "','signers':['" + C + "']}}]}"));
        Check.equal(4L, set.revision, "the set's revision");
        Rule rule = set.rules.get(0);
        Check.equal("An example rule.", rule.explanation, "the explanation is kept as written");
        Check.equal(List.of(new Observation(Kind.RELEASE, Category.MALWARE, "lab-feed", "example-rule:v3", "lab_feed",
            new Review("example-reviewer", "independent-lab", "2026-11-30", true), "An example rule.")),
            set.match(Facts.of(APK), NOW),
            "the rule's own kind, category, source, group, review and explanation, with its ID and version as evidence");
    }

    /** A rule cannot claim what the table ignores: no review on weak kinds, no promotion of PUA or known good. */
    public static void testRulesCannotClaimWhatTheTableIgnores() throws Exception {
        String promotes = ",'review':{'reviewer':'example-reviewer','group':'independent-lab','date':'2026-11-30','promotes':true}";
        String holds = promotes.replace("true", "false");
        String release = "{'package':'" + PACKAGE + "','signers':['" + C + "']}";
        for (String bad : List.of(
                rule("x", "permission", "malware", "{'permission':'" + READ_SMS + "'}", holds),
                rule("x", "signer", "malware", "{'certificate':'" + C + "'}", promotes),
                rule("x", "exact-hash", "pua", "{'sha256':'" + A + "'}", promotes),
                rule("x", "release", "known-good", release, promotes),
                rule("x", "permission", "known-good", "{'permission':'" + READ_SMS + "'}", ""),
                rule("x", "exact-hash", "test-marker", "{'sha256':'" + A + "'}", ""))) {
            Check.fails(RuleFormatException.class, () -> read(bad));
        }
        Check.equal(1, read(rule("x", "exact-hash", "pua", "{'sha256':'" + A + "'}", holds)).rules.size(),
            "a review that holds a PUA label is a record of that review");
        Check.equal(1, read(rule("x", "release", "known-good", release, holds)).rules.size(), "and so is one of a vetted release");
    }

    public static void testRulesFeedTheTable() throws Exception {
        String promotes = ",'review':{'reviewer':'example-reviewer','group':'independent-lab','date':'2026-11-30','promotes':true}";
        RuleSet set = read(
            rule("promoted", "release", "malware", "{'package':'" + PACKAGE + "','signers':['" + C + "']}", promotes),
            rule("sms", "permission", "pua", "{'permission':'" + READ_SMS + "'}", ""));
        Facts facts = Facts.of(APK, Set.of(READ_SMS), Set.of());
        Decision decision = EvidencePolicy.decide(APK, set.match(facts, NOW), Set.of(), List.of(), NOW);
        Check.equal(Verdict.HIGH_CONFIDENCE, decision.verdict, "a reviewed release rule, promoted by an independent group");

        RuleSet weak = read(rule("sms", "permission", "pua", "{'permission':'" + READ_SMS + "'}", ""),
            rule("vetted", "release", "known-good", "{'package':'" + PACKAGE + "','signers':['" + C + "']}", ""));
        Decision vetted = EvidencePolicy.decide(APK, weak.match(facts, NOW), Set.of(), List.of(), NOW);
        Check.equal(Verdict.NO_KNOWN_MATCH, vetted.verdict, "a vetted release sets aside a permission rule");
        Check.equal(1, vetted.setAside.size(), "which stays in the decision");
    }
}
