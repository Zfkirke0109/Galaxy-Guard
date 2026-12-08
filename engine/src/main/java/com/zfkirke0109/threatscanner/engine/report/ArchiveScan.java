package com.zfkirke0109.threatscanner.engine.report;

import com.zfkirke0109.threatscanner.engine.archive.ArchiveListing;
import com.zfkirke0109.threatscanner.engine.policy.Subject;
import com.zfkirke0109.threatscanner.engine.rules.Facts;
import com.zfkirke0109.threatscanner.engine.rules.RuleSet;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/**
 * Issue 11.1: decides each member of an archive that was read whole as a file, as {@link DocumentScan} decides a picked
 * file: its digest against the database, and against the rules that match it at the time given. Nothing is looked up
 * once the check is cancelled, and a member whose lookup failed or was cancelled keeps an incomplete report. The listing
 * comes from {@link com.zfkirke0109.threatscanner.engine.archive.ArchiveReader}; nothing here reads the archive again.
 */
public final class ArchiveScan {
    private ArchiveScan() {}

    /**
     * Decides the members of [listing] against [lookup], which must answer from one generation, and [rules] at [now]
     * (milliseconds since the epoch). [rules] may be null: then no rule set was checked, and each report says so.
     */
    public static ArchiveReport decide(ArchiveListing listing, DocumentScan.Lookup lookup, RuleSet rules, long now,
                                       BooleanSupplier cancelled) {
        Objects.requireNonNull(lookup, "lookup");
        Objects.requireNonNull(cancelled, "cancelled");
        List<ScanReport> reports = new ArrayList<>(listing.members.size());
        for (ArchiveListing.Member member : listing.members) {
            if (member.sha256 == null) {
                reports.add(null);
                continue;
            }
            DocumentScan.Read read = DocumentScan.lookUp(member.sha256, member.size, lookup, cancelled);
            reports.add(read.stopped != null ? read.stopped : read.decide(Facts.of(Subject.file(member.sha256)), rules, now));
        }
        return ArchiveReport.of(listing, reports);
    }
}
