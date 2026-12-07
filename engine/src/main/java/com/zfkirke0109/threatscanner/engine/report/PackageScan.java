package com.zfkirke0109.threatscanner.engine.report;

import com.zfkirke0109.threatscanner.engine.identity.PackageNames;
import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity;
import com.zfkirke0109.threatscanner.engine.policy.Release;
import com.zfkirke0109.threatscanner.engine.policy.Subject;
import com.zfkirke0109.threatscanner.engine.rules.Facts;
import com.zfkirke0109.threatscanner.engine.rules.RuleSet;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;

/**
 * Checks one installed package: takes a snapshot, hashes the base APK and every split whole, and takes another
 * snapshot. If the two differ, the package was updated, replaced or removed while it was read, so the results
 * describe no single install: it is read once more, and if it changes again it is reported as {@link Reason#CHANGED}.
 * Issue 10.5: checked against a rule set, the base APK is decided as the release that the platform verified, with the
 * permissions and manifest signals it reported, and each split as a file.
 */
public final class PackageScan {
    /** The first read and one retry. */
    public static final int ATTEMPTS = 2;

    private PackageScan() {}

    /** The platform's view of installed packages. */
    public interface Packages {
        /** The package as installed now, or null when it is not installed or not visible. */
        PackageSnapshot snapshot(String packageName) throws Exception;
    }

    /** Opens one APK by the path a snapshot gave. */
    public interface UnitOpener { InputStream open(String path) throws IOException; }

    /** A check against the database alone, with no rule set. */
    public static PackageReport run(String packageName, Packages packages, UnitOpener opener, DocumentScan.Lookup lookup,
                                    BooleanSupplier cancelled, long maxBytes) {
        return run(packageName, packages, opener, lookup, null, System.currentTimeMillis(), cancelled, maxBytes);
    }

    /**
     * @param lookup checks every unit against one generation; the caller pins it for the whole check.
     * @param rules the rule set every unit is checked against, at {@code now} in milliseconds since the epoch; null for none.
     * @param maxBytes the whole-file limit for each unit.
     */
    public static PackageReport run(String packageName, Packages packages, UnitOpener opener, DocumentScan.Lookup lookup,
                                    RuleSet rules, long now, BooleanSupplier cancelled, long maxBytes) {
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            PackageSnapshot before = snapshot(packages, packageName);
            if (before == null) return PackageReport.incomplete(packageName, Reason.UNAVAILABLE);
            List<String> paths = new ArrayList<>();
            paths.add(before.basePath);
            for (PackageSnapshot.Split split : before.splits) paths.add(split.path);
            List<ScanReport> reports = new ArrayList<>();
            for (int i = 0; i < paths.size(); i++) {
                if (cancelled.getAsBoolean()) break;
                String path = paths.get(i);
                DocumentScan.Read read = DocumentScan.read(() -> opener.open(path), lookup, cancelled, maxBytes);
                if (read.stopped != null) {
                    reports.add(read.stopped);
                    continue;
                }
                Facts facts = i == 0 ? baseFacts(before, read.sha256) : Facts.of(Subject.file(read.sha256));
                reports.add(read.decide(facts, rules, now));
            }
            if (cancelled.getAsBoolean()) return PackageReport.incomplete(packageName, Reason.CANCELLED);
            if (before.equals(snapshot(packages, packageName))) return PackageReport.of(before, reports);
        }
        return PackageReport.incomplete(packageName, Reason.CHANGED);
    }

    /**
     * What the platform established about the base APK whose digest is {@code sha256}: the release it verified when it
     * installed the package, if it reported verified signers for a name Android accepts, and the permissions and manifest
     * signals, if they were read. A split is a file: the package's release and manifest are decided once, with its base.
     */
    private static Facts baseFacts(PackageSnapshot snapshot, String sha256) {
        SignerIdentity signers = snapshot.signers;
        Subject subject = signers != null && signers.status == SignerIdentity.Status.VERIFIED && PackageNames.isValid(snapshot.packageName)
            ? Subject.apk(sha256, new Release(snapshot.packageName, signers.current, snapshot.versionCode))
            : Subject.file(sha256);
        return snapshot.permissions == null ? Facts.of(subject) : Facts.of(subject, snapshot.permissions, snapshot.signals);
    }

    /** A snapshot that cannot be taken counts as no package: the check claims nothing for it. */
    private static PackageSnapshot snapshot(Packages packages, String packageName) {
        try {
            return packages.snapshot(packageName);
        } catch (Exception ex) {
            return null;
        }
    }
}
