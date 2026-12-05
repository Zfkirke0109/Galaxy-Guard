package com.zfkirke0109.threatscanner.engine.report;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;

/**
 * Checks one installed package: takes a snapshot, hashes the base APK and every split whole, and takes another
 * snapshot. If the two differ, the package was updated, replaced or removed while it was read, so the results
 * describe no single install: it is read once more, and if it changes again it is reported as {@link Reason#CHANGED}.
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

    /**
     * @param lookup checks every unit against one generation; the caller pins it for the whole check.
     * @param maxBytes the whole-file limit for each unit.
     */
    public static PackageReport run(String packageName, Packages packages, UnitOpener opener, DocumentScan.Lookup lookup,
                                    BooleanSupplier cancelled, long maxBytes) {
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            PackageSnapshot before = snapshot(packages, packageName);
            if (before == null) return PackageReport.incomplete(packageName, Reason.UNAVAILABLE);
            List<String> paths = new ArrayList<>();
            paths.add(before.basePath);
            for (PackageSnapshot.Split split : before.splits) paths.add(split.path);
            List<ScanReport> reports = new ArrayList<>();
            for (String path : paths) {
                if (cancelled.getAsBoolean()) break;
                reports.add(DocumentScan.run(() -> opener.open(path), lookup, cancelled, maxBytes));
            }
            if (cancelled.getAsBoolean()) return PackageReport.incomplete(packageName, Reason.CANCELLED);
            if (before.equals(snapshot(packages, packageName))) return PackageReport.of(before, reports);
        }
        return PackageReport.incomplete(packageName, Reason.CHANGED);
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
