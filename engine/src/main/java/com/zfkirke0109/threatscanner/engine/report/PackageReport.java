package com.zfkirke0109.threatscanner.engine.report;

import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Result of checking one installed package: one whole-file {@link ScanReport} per unit (the base APK, then each split)
 * and the package's verdict and coverage. A finding keeps the unit it came from. Units that were not read lower the
 * coverage and keep their own reasons. A package that could not be checked as a whole has a package-level reason and
 * no unit results.
 */
public final class PackageReport {
    public static final int SCHEMA = 1;

    public final String packageName;
    /** The checked version, or null when no consistent snapshot of the package was read. */
    public final Long versionCode;
    public final Verdict verdict;
    public final Coverage coverage;
    /** Set only when the coverage is INCOMPLETE. A partial result's missed units carry their own reasons. */
    public final Reason reason;
    public final DatabaseIdentity database;
    public final List<Unit> units;
    /**
     * The signers the platform reported for the install that was checked; null when it reported none or no consistent
     * snapshot was read. Issue 09.3.
     */
    public final SignerIdentity signers;

    /** One APK of the package. */
    public static final class Unit {
        /** The split's name, or null for the base APK. */
        public final String split;
        public final ScanReport report;

        public Unit(String split, ScanReport report) {
            this.split = split;
            this.report = Objects.requireNonNull(report, "report");
        }

        @Override public boolean equals(Object other) {
            if (!(other instanceof Unit)) return false;
            Unit o = (Unit) other;
            return Objects.equals(split, o.split) && report.equals(o.report);
        }

        @Override public int hashCode() { return Objects.hash(split, report); }

        @Override public String toString() { return (split == null ? "base" : "split " + split) + ": " + report; }
    }

    private PackageReport(String packageName, Long versionCode, Verdict verdict, Coverage coverage, Reason reason,
                          DatabaseIdentity database, List<Unit> units, SignerIdentity signers) {
        this.packageName = Objects.requireNonNull(packageName, "packageName");
        this.versionCode = versionCode;
        this.verdict = verdict;
        this.coverage = coverage;
        this.reason = reason;
        this.database = database;
        this.units = List.copyOf(units);
        this.signers = signers;
    }

    /** A package that was not checked as a whole: it changed twice, was removed, or the check was stopped. */
    public static PackageReport incomplete(String packageName, Reason reason) {
        Objects.requireNonNull(reason, "reason");
        return new PackageReport(packageName, null, Verdict.NONE, Coverage.INCOMPLETE, reason, null, List.of(), null);
    }

    /**
     * Combines the unit reports of one consistent snapshot, given in its order: base first, then each split. Every
     * unit must have been checked against the same generation.
     */
    public static PackageReport of(PackageSnapshot snapshot, List<ScanReport> reports) {
        if (reports.size() != snapshot.splits.size() + 1) {
            throw new IllegalArgumentException("One report per unit: " + (snapshot.splits.size() + 1) + " units, " + reports.size() + " reports");
        }
        List<Unit> units = new ArrayList<>();
        DatabaseIdentity database = null;
        Verdict strongest = null;
        int read = 0;
        for (int i = 0; i < reports.size(); i++) {
            ScanReport report = Objects.requireNonNull(reports.get(i), "report");
            units.add(new Unit(i == 0 ? null : snapshot.splits.get(i - 1).name, report));
            if (report.database != null) {
                if (database != null && !database.equals(report.database)) {
                    throw new IllegalArgumentException("A package is checked against one generation: " + database + ", " + report.database);
                }
                database = report.database;
            }
            if (report.coverage == Coverage.COMPLETE) {
                read++;
                if (rank(report.verdict) > rank(strongest)) strongest = report.verdict;
            }
        }
        if (read == 0) {
            // No unit was read, so there is no package result. The base APK's reason stands for the package.
            return new PackageReport(snapshot.packageName, snapshot.versionCode, Verdict.NONE, Coverage.INCOMPLETE,
                reports.get(0).reason, database, units, snapshot.signers);
        }
        Coverage coverage = read == reports.size() ? Coverage.COMPLETE : Coverage.PARTIAL;
        Verdict verdict;
        if (strongest != Verdict.NO_KNOWN_MATCH) {
            verdict = strongest;
        } else {
            // "No known match" is a claim about every unit; an unread unit could hold evidence.
            verdict = coverage == Coverage.COMPLETE ? Verdict.NO_KNOWN_MATCH : Verdict.NONE;
        }
        return new PackageReport(snapshot.packageName, snapshot.versionCode, verdict, coverage, null, database, units,
            snapshot.signers);
    }

    /**
     * Which unit verdict speaks for the package, or member verdict for an archive: threat evidence outranks the
     * project's test marker.
     */
    static int rank(Verdict verdict) {
        if (verdict == null) return -1;
        switch (verdict) {
            case HIGH_CONFIDENCE: return 3;
            case REVIEW: return 2;
            case SELF_TEST: return 1;
            case NO_KNOWN_MATCH: return 0;
            default: throw new IllegalArgumentException("A complete unit has a verdict: " + verdict);
        }
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof PackageReport)) return false;
        PackageReport o = (PackageReport) other;
        return packageName.equals(o.packageName) && Objects.equals(versionCode, o.versionCode) && verdict == o.verdict
            && coverage == o.coverage && reason == o.reason && Objects.equals(database, o.database) && units.equals(o.units)
            && Objects.equals(signers, o.signers);
    }

    @Override public int hashCode() {
        return Objects.hash(packageName, versionCode, verdict, coverage, reason, database, units, signers);
    }

    @Override public String toString() {
        return "PackageReport{" + packageName + (versionCode == null ? "" : " v" + versionCode) + ", " + verdict + ", "
            + coverage + (reason == null ? "" : ", " + reason) + ", " + database + ", " + units + ", " + signers + "}";
    }
}
