package com.zfkirke0109.threatscanner.engine;

import static com.zfkirke0109.threatscanner.engine.Check.equal;
import static com.zfkirke0109.threatscanner.engine.Check.fails;
import static com.zfkirke0109.threatscanner.engine.Check.that;

import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity;
import com.zfkirke0109.threatscanner.engine.identity.SignerSet;
import com.zfkirke0109.threatscanner.engine.report.Coverage;
import com.zfkirke0109.threatscanner.engine.report.DatabaseIdentity;
import com.zfkirke0109.threatscanner.engine.report.DocumentScan;
import com.zfkirke0109.threatscanner.engine.report.PackageReport;
import com.zfkirke0109.threatscanner.engine.report.PackageScan;
import com.zfkirke0109.threatscanner.engine.report.PackageSnapshot;
import com.zfkirke0109.threatscanner.engine.report.Reason;
import com.zfkirke0109.threatscanner.engine.report.ScanReport;
import com.zfkirke0109.threatscanner.engine.report.Verdict;
import java.io.ByteArrayInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Issue 08: an installed package is its base APK plus every split, each hashed whole. A finding names the unit it
 * came from, an unread unit lowers coverage without hiding a finding, and a package that changes while it is read
 * is read once more and then reported as changed. The files are harmless project-made bytes, not real APKs.
 */
public final class PackageScanTest {
    private static final DatabaseIdentity DB =
        new DatabaseIdentity("synthetic", "0123456789abcdef0123", "2026-11-30T12:00:00Z", 1, 2);
    private static final String PACKAGE = "org.example.harmless";
    // Synthetic certificate digests: one signer, and the same app after it rotated to another key.
    private static final SignerIdentity SIGNED = SignerIdentity.verified(SignerSet.ofDigests(List.of("a".repeat(64))), List.of());
    private static final SignerIdentity ROTATED =
        SignerIdentity.verified(SignerSet.ofDigests(List.of("b".repeat(64))), List.of("a".repeat(64)));

    private static final byte[] BASE = bytes("harmless base unit\n");
    private static final byte[] SPLIT = bytes("harmless feature split\n");

    private static byte[] bytes(String text) { return text.getBytes(StandardCharsets.UTF_8); }

    private static String sha256(byte[] data) throws IOException {
        return DigestScanner.hash(new ByteArrayInputStream(data), data.length, () -> false);
    }

    private static PackageSnapshot snapshot(long version, String basePath, String... splits) {
        List<PackageSnapshot.Split> list = new ArrayList<>();
        for (int i = 0; i < splits.length; i += 2) list.add(new PackageSnapshot.Split(splits[i], splits[i + 1]));
        return new PackageSnapshot(PACKAGE, version, 1_700_000_000_000L + version, basePath, list, SIGNED);
    }

    /** Answers each snapshot request in turn and keeps answering the last one. Null is a package that is gone. */
    private static PackageScan.Packages answers(PackageSnapshot... snapshots) {
        List<PackageSnapshot> answers = Arrays.asList(snapshots);
        int[] next = {0};
        return name -> {
            equal(PACKAGE, name, "snapshots are taken of the package being checked");
            return answers.get(Math.min(next[0]++, answers.size() - 1));
        };
    }

    /** Files by path. A missing path is a removed file, as when an update deletes the old directory. */
    private static final class Files implements PackageScan.UnitOpener {
        final Map<String, byte[]> contents = new HashMap<>();
        final Map<String, Exception> failures = new HashMap<>();
        final List<String> opened = new ArrayList<>();

        Files with(String path, byte[] data) {
            contents.put(path, data);
            return this;
        }

        @Override public InputStream open(String path) throws IOException {
            opened.add(path);
            Exception failure = failures.get(path);
            if (failure instanceof IOException) throw (IOException) failure;
            if (failure instanceof RuntimeException) throw (RuntimeException) failure;
            byte[] data = contents.get(path);
            if (data == null) throw new FileNotFoundException(path);
            return new ByteArrayInputStream(data);
        }
    }

    private static DocumentScan.Lookup listing(String... digests) {
        Set<String> listed = Set.of(digests);
        return digest -> new DocumentScan.LookupResult(listed.contains(digest), DB);
    }

    private static PackageReport run(PackageScan.Packages packages, Files files, DocumentScan.Lookup lookup) {
        return PackageScan.run(PACKAGE, packages, files, lookup, () -> false, DigestScanner.MAX_BYTES);
    }

    public static void testAFindingNamesTheSplitItCameFrom() throws Exception {
        Files files = new Files().with("/data/app/a/base.apk", BASE).with("/data/app/a/split_feature.apk", SPLIT);
        PackageReport report = run(answers(snapshot(7, "/data/app/a/base.apk", "feature", "/data/app/a/split_feature.apk")),
            files, listing(sha256(SPLIT)));

        equal(PACKAGE, report.packageName, "package name");
        equal(7L, report.versionCode, "version code from the snapshot");
        equal(Verdict.REVIEW, report.verdict, "a listed split makes the package review-level");
        equal(Coverage.COMPLETE, report.coverage, "every unit was read");
        equal(null, report.reason, "a complete package has no reason");
        equal(DB, report.database, "the package is stamped with the database checked");
        equal(2, report.units.size(), "base and split");

        PackageReport.Unit base = report.units.get(0);
        equal(null, base.split, "the base APK comes first and has no split name");
        equal(Verdict.NO_KNOWN_MATCH, base.report.verdict, "the base APK is not listed");
        equal(sha256(BASE), base.report.sha256, "base digest");

        PackageReport.Unit split = report.units.get(1);
        equal("feature", split.split, "the split is named");
        equal(Verdict.REVIEW, split.report.verdict, "the finding is the split's");
        equal(sha256(SPLIT), split.report.sha256, "split digest");
        equal(sha256(SPLIT), split.report.evidence.get(0).evidenceId, "the evidence is the split's digest");
        equal(List.of("/data/app/a/base.apk", "/data/app/a/split_feature.apk"), files.opened, "each unit is read once");
    }

    public static void testWithoutAFindingEveryUnitMustBeRead() throws Exception {
        Files files = new Files().with("/a/base.apk", BASE).with("/a/split_feature.apk", SPLIT);
        PackageReport clean = run(answers(snapshot(1, "/a/base.apk", "feature", "/a/split_feature.apk")), files, listing());
        equal(Verdict.NO_KNOWN_MATCH, clean.verdict, "no unit is listed");
        equal(Coverage.COMPLETE, clean.coverage, "both units were read");

        files.failures.put("/a/split_feature.apk", new IOException("synthetic read failure"));
        PackageReport partial = run(answers(snapshot(1, "/a/base.apk", "feature", "/a/split_feature.apk")), files, listing());
        equal(Verdict.NONE, partial.verdict, "an unread split could hold evidence, so there is no verdict");
        equal(Coverage.PARTIAL, partial.coverage, "one of two units was read");
        equal(null, partial.reason, "each missed unit carries its own reason");
        equal(Coverage.COMPLETE, partial.units.get(0).report.coverage, "the base result is kept");
        equal(Reason.READ_ERROR, partial.units.get(1).report.reason, "the split's reason");
    }

    public static void testAnUnreadUnitDoesNotHideAFinding() throws Exception {
        Files files = new Files().with("/a/base.apk", BASE);
        PackageReport report = run(answers(snapshot(1, "/a/base.apk", "config.arm64_v8a", "/a/split_config.arm64_v8a.apk")),
            files, listing(sha256(BASE)));
        equal(Verdict.REVIEW, report.verdict, "the base finding stands");
        equal(Coverage.PARTIAL, report.coverage, "finding plus partial coverage");
        equal(Reason.UNAVAILABLE, report.units.get(1).report.reason, "the missing split is listed with its reason");
        equal("config.arm64_v8a", report.units.get(1).split, "the missing split is named");
    }

    public static void testAnUnreadablePackageClaimsNoCoverage() throws Exception {
        Files files = new Files();
        files.failures.put("/a/base.apk", new SecurityException("synthetic: permission denied"));
        files.failures.put("/a/split_feature.apk", new FileNotFoundException("/a/split_feature.apk"));
        PackageReport report = run(answers(snapshot(1, "/a/base.apk", "feature", "/a/split_feature.apk")), files, listing());
        equal(Verdict.NONE, report.verdict, "nothing was read");
        equal(Coverage.INCOMPLETE, report.coverage, "no unit was read");
        equal(Reason.ACCESS_DENIED, report.reason, "the base APK's reason");
        equal(Reason.UNAVAILABLE, report.units.get(1).report.reason, "the split's own reason");
        equal(2, report.units.size(), "every missed unit is listed");
        that(report.units.stream().allMatch(u -> u.report.sha256 == null), "no digest is claimed");
    }

    public static void testAChangedPackageIsReadOnceMore() throws Exception {
        // An update between the snapshots before and after the read: version 1 at /old, then version 2 at /new.
        Files files = new Files().with("/old/base.apk", BASE).with("/new/base.apk", SPLIT);
        PackageReport report = run(answers(snapshot(1, "/old/base.apk"), snapshot(2, "/new/base.apk")), files, listing());
        equal(List.of("/old/base.apk", "/new/base.apk"), files.opened, "the second attempt reads the new version");
        equal(Coverage.COMPLETE, report.coverage, "the second attempt saw no change");
        equal(2L, report.versionCode, "the result is the new version's");
        equal(sha256(SPLIT), report.units.get(0).report.sha256, "and its digest");
    }

    public static void testAPackageThatKeepsChangingIsReportedAsChanged() throws Exception {
        Files files = new Files().with("/1/base.apk", BASE).with("/2/base.apk", BASE).with("/3/base.apk", BASE);
        PackageReport report = run(answers(snapshot(1, "/1/base.apk"), snapshot(2, "/2/base.apk"),
            snapshot(2, "/2/base.apk"), snapshot(3, "/3/base.apk")), files, listing(sha256(BASE)));
        equal(Verdict.NONE, report.verdict, "no verdict for a package that changed during both reads");
        equal(Coverage.INCOMPLETE, report.coverage, "changed");
        equal(Reason.CHANGED, report.reason, "changed");
        that(report.units.isEmpty(), "results from versions that are gone are discarded");
        equal(2, files.opened.size(), "exactly one retry");
    }

    public static void testAnyRecordedFieldCountsAsAChange() throws Exception {
        PackageSnapshot base = snapshot(1, "/a/base.apk", "feature", "/a/split_feature.apk");
        List<PackageSnapshot> changes = List.of(
            new PackageSnapshot(PACKAGE, 1, base.lastUpdateTime + 1, "/a/base.apk", base.splits, SIGNED),
            new PackageSnapshot(PACKAGE, 1, base.lastUpdateTime, "/a/base.apk", base.splits, ROTATED),
            new PackageSnapshot(PACKAGE, 1, base.lastUpdateTime, "/a/base.apk", base.splits, null),
            snapshot(1, "/b/base.apk", "feature", "/a/split_feature.apk"),
            snapshot(1, "/a/base.apk"),
            snapshot(1, "/a/base.apk", "feature", "/b/split_feature.apk"),
            snapshot(1, "/a/base.apk", "feature", "/a/split_feature.apk", "extra", "/a/split_extra.apk"));
        for (PackageSnapshot changed : changes) {
            that(!base.equals(changed), "a different snapshot: " + changed);
            Files files = new Files().with("/a/base.apk", BASE).with("/a/split_feature.apk", SPLIT)
                .with("/b/base.apk", BASE).with("/b/split_feature.apk", SPLIT).with("/a/split_extra.apk", SPLIT);
            PackageReport report = run(answers(base, changed, base, changed), files, listing());
            equal(Reason.CHANGED, report.reason, "changed twice: " + changed);
        }
        equal(snapshot(1, "/a/base.apk", "feature", "/a/split_feature.apk"), base, "equal snapshots are no change");
    }

    public static void testTheReportNamesTheSignersOfTheInstallItRead() throws Exception {
        // Issue 09.3: the signers the platform reports are part of a snapshot, like the version and the paths.
        Files files = new Files().with("/a/base.apk", BASE);
        PackageSnapshot signed = new PackageSnapshot(PACKAGE, 1, 5, "/a/base.apk", List.of(), SIGNED);
        PackageSnapshot rotated = new PackageSnapshot(PACKAGE, 1, 5, "/a/base.apk", List.of(), ROTATED);
        equal(ROTATED, run(answers(rotated), files, listing()).signers, "the signers of the install that was read");

        // The signing key changed between the snapshots and nothing else did: the package is read once more.
        files.opened.clear();
        PackageReport changed = run(answers(signed, rotated), files, listing());
        equal(2, files.opened.size(), "a signer change is a change of the install");
        equal(ROTATED, changed.signers, "the result is the second install's");

        PackageSnapshot unknown = new PackageSnapshot(PACKAGE, 1, 5, "/a/base.apk", List.of(), null);
        equal(null, run(answers(unknown), files, listing()).signers, "no signers when the platform reported none");
        equal(null, run(name -> null, files, listing()).signers, "a package that was not read has no signers");
        equal(null, PackageReport.incomplete(PACKAGE, Reason.CHANGED).signers, "nor does one that kept changing");
        that(!PackageReport.of(signed, List.of(ScanReport.complete(Verdict.NO_KNOWN_MATCH, sha256(BASE), BASE.length, DB, List.of())))
            .equals(PackageReport.of(rotated, List.of(ScanReport.complete(Verdict.NO_KNOWN_MATCH, sha256(BASE), BASE.length, DB, List.of())))),
            "reports of installs with other signers differ");
    }

    public static void testAPackageThatIsGoneIsUnavailable() throws Exception {
        PackageReport gone = run(name -> null, new Files(), listing());
        equal(Reason.UNAVAILABLE, gone.reason, "not installed when the check starts");
        equal(null, gone.versionCode, "no version for a package that was not seen");

        // Uninstalled while its base APK was read: the retry finds no package.
        Files files = new Files().with("/a/base.apk", BASE);
        PackageReport removed = run(answers(snapshot(1, "/a/base.apk"), null), files, listing());
        equal(Reason.UNAVAILABLE, removed.reason, "removed during the check");
        that(removed.units.isEmpty(), "nothing is kept from the removed package");

        PackageReport failed = run(name -> { throw new IllegalStateException("package service died"); }, files, listing());
        equal(Reason.UNAVAILABLE, failed.reason, "a failed snapshot is unavailable, not a result");
    }

    public static void testACancelledPackageKeepsNoUnitResults() throws Exception {
        AtomicBoolean cancelled = new AtomicBoolean();
        Files files = new Files().with("/a/base.apk", BASE).with("/a/split_feature.apk", SPLIT);
        PackageScan.UnitOpener cancelling = path -> {
            if (path.endsWith("split_feature.apk")) cancelled.set(true);
            return files.open(path);
        };
        PackageReport report = PackageScan.run(PACKAGE, answers(snapshot(1, "/a/base.apk", "feature", "/a/split_feature.apk")),
            cancelling, listing(), cancelled::get, DigestScanner.MAX_BYTES);
        equal(Reason.CANCELLED, report.reason, "cancelled while reading the split");
        equal(Coverage.INCOMPLETE, report.coverage, "a cancelled package has no partial result");
        that(report.units.isEmpty(), "no unit result is kept");
    }

    public static void testOneGenerationPerPackage() throws Exception {
        DatabaseIdentity next = new DatabaseIdentity("synthetic", "1123456789abcdef0123", "2026-12-01T12:00:00Z", 1, 3);
        ScanReport first = ScanReport.complete(Verdict.NO_KNOWN_MATCH, sha256(BASE), BASE.length, DB, List.of());
        ScanReport second = ScanReport.complete(Verdict.NO_KNOWN_MATCH, sha256(SPLIT), SPLIT.length, next, List.of());
        PackageSnapshot snapshot = snapshot(1, "/a/base.apk", "feature", "/a/split_feature.apk");
        fails(IllegalArgumentException.class, () -> PackageReport.of(snapshot, List.of(first, second)));
        fails(IllegalArgumentException.class, () -> PackageReport.of(snapshot, List.of(first)));
    }

    public static void testSnapshotsAreWellFormed() throws Exception {
        fails(IllegalArgumentException.class, () -> snapshot(1, "/a/base.apk", "feature", "/a/x.apk", "feature", "/a/y.apk"));
        fails(IllegalArgumentException.class, () -> snapshot(1, "/a/base.apk", "feature", "/a/base.apk"));
        fails(IllegalArgumentException.class, () -> snapshot(1, "/a/base.apk", "one", "/a/x.apk", "two", "/a/x.apk"));
        fails(NullPointerException.class, () -> snapshot(1, null));
        fails(IllegalArgumentException.class, () -> new PackageSnapshot("", 1, 1, "/a/base.apk", List.of(), SIGNED));
        PackageSnapshot ordered = snapshot(1, "/a/base.apk", "b", "/a/b.apk", "a", "/a/a.apk");
        equal(List.of("b", "a"), ordered.splits.stream().map(s -> s.name).collect(java.util.stream.Collectors.toList()),
            "splits keep the platform's order");
    }
}
