package com.zfkirke0109.threatscanner.engine;

import static com.zfkirke0109.threatscanner.engine.Check.equal;
import static com.zfkirke0109.threatscanner.engine.Check.fails;
import static com.zfkirke0109.threatscanner.engine.Check.that;

import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity;
import com.zfkirke0109.threatscanner.engine.identity.SignerSet;
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity;
import com.zfkirke0109.threatscanner.engine.report.DocumentScan;
import com.zfkirke0109.threatscanner.engine.report.PackageReport;
import com.zfkirke0109.threatscanner.engine.report.PackageScan;
import com.zfkirke0109.threatscanner.engine.report.PackageSnapshot;
import com.zfkirke0109.threatscanner.engine.report.Verdict;
import com.zfkirke0109.threatscanner.engine.rules.ManifestSignal;
import com.zfkirke0109.threatscanner.engine.rules.RuleSet;
import java.io.ByteArrayInputStream;
import java.io.FileNotFoundException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Issue 10.5: an installed app is checked against the project's rules as well as the database. Its base APK is decided
 * as the release that the platform verified when it installed the package, its name, exact current signers and version
 * code, with the permissions it requests and its manifest signals. Each split is decided as a file. Facts that the
 * platform did not report match nothing. The rules, certificates and files are synthetic.
 */
public final class PackageRulesTest {
    private static final DatabaseIdentity DB =
        new DatabaseIdentity("synthetic", "0123456789abcdef0123", "2026-11-30T12:00:00Z", 1, 2);
    private static final String PACKAGE = "org.example.harmless";
    private static final String A = "a".repeat(64);
    private static final String B = "b".repeat(64);
    private static final SignerIdentity SIGNED = SignerIdentity.verified(SignerSet.ofDigests(List.of(A)), List.of());
    /** The same app after it rotated from key A to key B: A is its history, not a current signer. */
    private static final SignerIdentity ROTATED = SignerIdentity.verified(SignerSet.ofDigests(List.of(B)), List.of(A));
    private static final byte[] BASE = "harmless base unit\n".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SPLIT = "harmless feature split\n".getBytes(StandardCharsets.UTF_8);
    private static final long NOW = 1_800_000_000_000L;
    private static final String SMS = "android.permission.READ_SMS";

    private static String rule(String id, String kind, String category, String match) {
        return "{\"id\":\"" + id + "\",\"version\":1,\"kind\":\"" + kind + "\",\"category\":\"" + category
            + "\",\"explanation\":\"A synthetic " + kind + " rule.\",\"source\":\"lab\",\"group\":\"lab\",\"match\":" + match + "}";
    }

    /** One rule of each kind that only an app can match: none names a digest. */
    private static RuleSet rules() throws Exception {
        return RuleSet.parse(String.join(",",
            "{\"format\":\"ats-rules-v1\",\"revision\":9,\"rules\":[" + rule("release-rule", "release", "malware",
                "{\"package\":\"" + PACKAGE + "\",\"signers\":[\"" + A + "\"],\"min_version\":5,\"max_version\":7}"),
            rule("signer-rule", "signer", "pua", "{\"certificate\":\"" + A + "\"}"),
            rule("name-rule", "package-name", "pua", "{\"package\":\"" + PACKAGE + "\"}"),
            rule("permission-rule", "permission", "surveillance-associated", "{\"permission\":\"" + SMS + "\"}"),
            rule("manifest-rule", "manifest", "surveillance-associated", "{\"signal\":\"accessibility-service\"}") + "]}")
            .getBytes(StandardCharsets.UTF_8));
    }

    private static PackageSnapshot snapshot(long version, SignerIdentity signers, Set<String> permissions, Set<ManifestSignal> signals) {
        return new PackageSnapshot(PACKAGE, version, 1_700_000_000_000L, "/a/base.apk",
            List.of(new PackageSnapshot.Split("feature", "/a/split_feature.apk")), signers, permissions, signals);
    }

    /** Reads the base APK and its one split, which no database lists, and checks them against {@code rules}. */
    private static PackageReport run(PackageSnapshot snapshot, RuleSet rules) {
        PackageScan.UnitOpener files = path -> {
            if (path.equals("/a/base.apk")) return new ByteArrayInputStream(BASE);
            if (path.equals("/a/split_feature.apk")) return new ByteArrayInputStream(SPLIT);
            throw new FileNotFoundException(path);
        };
        DocumentScan.Lookup unlisted = digest -> new DocumentScan.LookupResult(false, DB);
        return PackageScan.run(PACKAGE, name -> snapshot, files, unlisted, rules, NOW, () -> false, DigestScanner.MAX_BYTES);
    }

    /** The evidence IDs in one unit's report, in the report's order: unit 0 is the base APK, unit 1 the split. */
    private static List<String> evidence(PackageReport report, int unit) {
        return report.units.get(unit).report.evidence.stream().map(e -> e.evidenceId).collect(Collectors.toList());
    }

    public static void testTheBaseApkIsTheReleaseThePlatformVerified() throws Exception {
        PackageReport report = run(snapshot(7, SIGNED, Set.of(), Set.of()), rules());
        equal(List.of("release-rule:v1", "signer-rule:v1", "name-rule:v1"), evidence(report, 0),
            "the release, its signer and its name, strongest first");
        equal(Verdict.REVIEW, report.units.get(0).report.verdict, "a malware label without a review is a review");
        equal(List.of(), evidence(report, 1), "a split is a file: release rules are about the package, decided once");
        equal(Verdict.NO_KNOWN_MATCH, report.units.get(1).report.verdict, "nothing matches the split");
        equal(Verdict.REVIEW, report.verdict, "the package's verdict is its base APK's");

        equal(List.of("signer-rule:v1", "name-rule:v1"), evidence(run(snapshot(8, SIGNED, Set.of(), Set.of()), rules()), 0),
            "a version above the release's range is another release");
        equal(List.of("signer-rule:v1", "name-rule:v1"), evidence(run(snapshot(4, SIGNED, Set.of(), Set.of()), rules()), 0),
            "and so is one below it");
        equal(List.of("name-rule:v1"), evidence(run(snapshot(7, ROTATED, Set.of(), Set.of()), rules()), 0),
            "a key the app rotated from is history: neither the release's signers nor a current signer");
    }

    public static void testWithoutVerifiedSignersThereIsNoRelease() throws Exception {
        for (SignerIdentity signers : Arrays.asList(null, SignerIdentity.unsigned(), SignerIdentity.invalid())) {
            PackageReport report = run(snapshot(7, signers, Set.of(), Set.of()), rules());
            equal(List.of(), evidence(report, 0), "no release, signer or name without signers the platform verified: " + signers);
            equal(Verdict.NO_KNOWN_MATCH, report.verdict, "nothing else matched: " + signers);
        }
        // A name Android would not accept names no release, whoever signed it: its signer rule cannot match either.
        PackageSnapshot misnamed = new PackageSnapshot("1org.example.harmless", 7, 1_700_000_000_000L, "/a/base.apk", List.of(),
            SIGNED, Set.of(), Set.of());
        equal(List.of(), evidence(run(misnamed, rules()), 0), "no release for a name Android would refuse");
    }

    public static void testPermissionsAndManifestSignalsAreTheBaseApks() throws Exception {
        PackageReport report = run(snapshot(1, null, Set.of(SMS, "android.permission.INTERNET"),
            Set.of(ManifestSignal.ACCESSIBILITY_SERVICE, ManifestSignal.VPN_SERVICE)), rules());
        equal(List.of("permission-rule:v1", "manifest-rule:v1"), evidence(report, 0),
            "a requested permission and a declared component, without a release");
        equal(Verdict.REVIEW, report.verdict, "weak signals are a review at most");
        equal(List.of(), evidence(report, 1), "the package's manifest facts are not the split's");

        PackageReport other = run(snapshot(1, null, Set.of("android.permission.INTERNET"), Set.of(ManifestSignal.INPUT_METHOD)), rules());
        equal(List.of(), evidence(other, 0), "only the named permission and signal match");

        PackageSnapshot unread = new PackageSnapshot(PACKAGE, 7, 1_700_000_000_000L, "/a/base.apk", List.of(), SIGNED);
        equal(null, unread.permissions, "a snapshot without them did not read the permissions");
        equal(null, unread.signals, "nor the manifest signals");
        equal(List.of("release-rule:v1", "signer-rule:v1", "name-rule:v1"), evidence(run(unread, rules()), 0),
            "facts that were not read match nothing, while the release still does");
    }

    public static void testEachUnitNamesTheRuleSetItWasCheckedAgainst() throws Exception {
        PackageReport report = run(snapshot(7, SIGNED, Set.of(), Set.of()), rules());
        for (PackageReport.Unit unit : report.units) equal(9L, unit.report.rules, "every unit names revision 9: " + unit);

        PackageScan.UnitOpener files = path -> new ByteArrayInputStream(path.endsWith("base.apk") ? BASE : SPLIT);
        PackageReport unchecked = PackageScan.run(PACKAGE, name -> snapshot(7, SIGNED, Set.of(), Set.of()), files,
            digest -> new DocumentScan.LookupResult(false, DB), () -> false, DigestScanner.MAX_BYTES);
        for (PackageReport.Unit unit : unchecked.units) equal(null, unit.report.rules, "no rule set, none named: " + unit);
    }

    public static void testPermissionsAndSignalsArePartOfTheInstall() throws Exception {
        PackageSnapshot base = snapshot(7, SIGNED, Set.of(SMS), Set.of(ManifestSignal.DEVICE_ADMIN));
        List<PackageSnapshot> changes = List.of(
            snapshot(7, SIGNED, Set.of(), Set.of(ManifestSignal.DEVICE_ADMIN)),
            snapshot(7, SIGNED, Set.of(SMS), Set.of()),
            snapshot(7, SIGNED, null, null));
        for (PackageSnapshot changed : changes) {
            that(!base.equals(changed) && !changed.equals(base), "an install with other facts: " + changed);
        }
        PackageSnapshot same = snapshot(7, SIGNED, Set.of(SMS), Set.of(ManifestSignal.DEVICE_ADMIN));
        equal(base, same, "the same facts are the same install");
        equal(base.hashCode(), same.hashCode(), "and hash alike");
        that(base.toString().contains(SMS) && base.toString().contains("DEVICE_ADMIN"), "a snapshot shows its facts");
        // A manifest is read whole: its permissions and its signals together, or neither.
        fails(IllegalArgumentException.class, () -> snapshot(7, SIGNED, Set.of(SMS), null));
        fails(IllegalArgumentException.class, () -> snapshot(7, SIGNED, null, Set.of()));
    }

    /** A snapshot keeps its own copy of what the platform reported: a caller cannot change an install afterwards. */
    public static void testASnapshotKeepsItsOwnCopyOfTheManifest() throws Exception {
        Set<String> permissions = new HashSet<>(Set.of(SMS));
        Set<ManifestSignal> signals = EnumSet.of(ManifestSignal.DEVICE_ADMIN);
        PackageSnapshot snapshot = snapshot(7, SIGNED, permissions, signals);
        permissions.add("android.permission.INTERNET");
        signals.add(ManifestSignal.VPN_SERVICE);
        equal(Set.of(SMS), snapshot.permissions, "the permissions as they were reported");
        equal(Set.of(ManifestSignal.DEVICE_ADMIN), snapshot.signals, "the signals as they were reported");
        fails(UnsupportedOperationException.class, () -> snapshot.permissions.add("android.permission.INTERNET"));
        fails(UnsupportedOperationException.class, () -> snapshot.signals.add(ManifestSignal.VPN_SERVICE));
    }

    public static void testManifestSignalsComeFromTheirOwnKindOfComponent() {
        equal(Set.of(ManifestSignal.ACCESSIBILITY_SERVICE, ManifestSignal.DEVICE_ADMIN),
            ManifestSignal.declaredBy(Arrays.asList(null, "android.permission.BIND_ACCESSIBILITY_SERVICE"),
                Arrays.asList("android.permission.BIND_DEVICE_ADMIN", null)),
            "a service and a receiver, each protected by its own system permission; unprotected components are nothing");
        for (ManifestSignal signal : ManifestSignal.values()) {
            boolean receiver = signal == ManifestSignal.DEVICE_ADMIN;
            List<String> protectedBy = List.of(signal.bindPermission);
            equal(Set.of(signal), receiver ? ManifestSignal.declaredBy(List.of(), protectedBy) : ManifestSignal.declaredBy(protectedBy, List.of()),
                "its own kind of component: " + signal);
            equal(Set.of(), receiver ? ManifestSignal.declaredBy(protectedBy, List.of()) : ManifestSignal.declaredBy(List.of(), protectedBy),
                "the other kind of component is not one: " + signal);
        }
        equal(Set.of(), ManifestSignal.declaredBy(List.of("android.permission.bind_accessibility_service",
            "BIND_ACCESSIBILITY_SERVICE", "android.permission.BIND_ACCESSIBILITY_SERVICE "), List.of()), "names are compared exactly");
        equal(Set.of(), ManifestSignal.declaredBy(List.of(), List.of()), "no components, no signals");
    }
}
