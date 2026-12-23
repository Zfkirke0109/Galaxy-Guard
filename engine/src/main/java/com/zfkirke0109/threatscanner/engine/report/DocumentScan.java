package com.zfkirke0109.threatscanner.engine.report;

import com.zfkirke0109.threatscanner.engine.DigestScanner;
import com.zfkirke0109.threatscanner.engine.policy.Category;
import com.zfkirke0109.threatscanner.engine.policy.Decision;
import com.zfkirke0109.threatscanner.engine.policy.EvidencePolicy;
import com.zfkirke0109.threatscanner.engine.policy.Kind;
import com.zfkirke0109.threatscanner.engine.policy.Observation;
import com.zfkirke0109.threatscanner.engine.policy.Subject;
import com.zfkirke0109.threatscanner.engine.policy.Withdrawal;
import com.zfkirke0109.threatscanner.engine.rules.Facts;
import com.zfkirke0109.threatscanner.engine.rules.RuleSet;
import java.io.FileNotFoundException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

/**
 * Hashes one selected document and checks the whole-file digest. Maps every way a read can stop to its own
 * {@link Reason}. The lookup runs only after EOF within budget and without cancellation. The verdict comes from
 * {@link EvidencePolicy}, the table every verdict comes from, with the observations of any rule that matches
 * (issue 10.4). A whole read can be decided again with more facts, such as an APK's release once its signature has
 * verified, without reading the file twice.
 */
public final class DocumentScan {
    /** The project's harmless test file, as evidence of its own: an exact file, never a threat. */
    private static final Observation SELF_TEST_MARKER =
        new Observation(Kind.EXACT_FILE, Category.TEST_MARKER, "project-self-test", "self-test-v1", "project", null);
    public static final Evidence SELF_TEST_EVIDENCE = SELF_TEST_MARKER.toEvidence();
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

    private DocumentScan() {}

    /** Opens the document. May return null when the provider has nothing to open. */
    public interface Opener { InputStream open() throws IOException; }

    public interface Lookup { LookupResult lookup(String sha256) throws Exception; }

    /** What a database says about one file: it lists it, it once did and withdrew its record (issue 14.6), or neither. */
    public static final class LookupResult {
        public final boolean listed;
        public final boolean withdrawn;
        public final DatabaseIdentity database;

        public LookupResult(boolean listed, DatabaseIdentity database) { this(listed, false, database); }

        private LookupResult(boolean listed, boolean withdrawn, DatabaseIdentity database) {
            if (database == null) throw new IllegalArgumentException("A lookup names its database");
            this.listed = listed;
            this.withdrawn = withdrawn;
            this.database = database;
        }

        /** The database's source withdrew its record of this file, so it does not list it. */
        public static LookupResult withdrawn(DatabaseIdentity database) { return new LookupResult(false, true, database); }
    }

    private static final class Counting extends FilterInputStream {
        long count;
        Counting(InputStream in) { super(in); }
        @Override public int read() throws IOException {
            int b = super.read();
            if (b >= 0) count++;
            return b;
        }
        @Override public int read(byte[] buffer, int offset, int length) throws IOException {
            int n = super.read(buffer, offset, length);
            if (n > 0) count += n;
            return n;
        }
    }

    /**
     * One whole read, before a decision: either the report of a read that stopped, or the digest, the byte count and
     * what the database said about the file.
     */
    public static final class Read {
        /** The report of a read that stopped; null when the whole file was read and looked up. */
        public final ScanReport stopped;
        public final String sha256;
        public final long bytesRead;
        public final DatabaseIdentity database;
        /** The database's record of this file; null when it has none. */
        private final Observation listing;
        /** What the database's source withdrew: that record, or nothing. */
        private final Set<Withdrawal> withdrawals;

        private Read(ScanReport stopped, String sha256, long bytesRead, DatabaseIdentity database, Observation listing,
                     Set<Withdrawal> withdrawals) {
            this.stopped = stopped;
            this.sha256 = sha256;
            this.bytesRead = bytesRead;
            this.database = database;
            this.listing = listing;
            this.withdrawals = withdrawals;
        }

        /**
         * The report on this file from the facts established about it, the rules that match them at {@code now}, and
         * the database's record. {@code rules} may be null: then no rule set was checked, and the report says so.
         */
        public ScanReport decide(Facts facts, RuleSet rules, long now) {
            if (stopped != null) throw new IllegalStateException("A read that stopped has no verdict");
            if (!facts.subject.sha256.equals(sha256)) throw new IllegalArgumentException("These facts are about another file");
            List<Observation> observations = new ArrayList<>();
            if (DigestScanner.SELF_TEST.equals(sha256)) observations.add(SELF_TEST_MARKER);
            if (listing != null) observations.add(listing);
            if (rules != null) observations.addAll(rules.match(facts, now));
            Decision decision = EvidencePolicy.decide(facts.subject, observations, withdrawals, List.of(), now);
            return ScanReport.complete(decision.verdict, sha256, bytesRead, database, decision.reportEvidence(),
                decision.flags, rules == null ? null : rules.revision);
        }

        private static Read stopped(ScanReport report) { return new Read(report, null, 0, null, null, Set.of()); }
    }

    /** A whole-file scan checked against no rule set. */
    public static ScanReport run(Opener opener, Lookup lookup, BooleanSupplier cancelled, long maxBytes) {
        return run(opener, lookup, null, cancelled, maxBytes);
    }

    /** A whole-file scan of a file as a file: its digest against the database and, when given, the rule set. */
    public static ScanReport run(Opener opener, Lookup lookup, RuleSet rules, BooleanSupplier cancelled, long maxBytes) {
        Read read = read(opener, lookup, cancelled, maxBytes);
        if (read.stopped != null) return read.stopped;
        return read.decide(Facts.of(Subject.file(read.sha256)), rules, System.currentTimeMillis());
    }

    /** Reads and hashes the whole file and looks it up, or says why it stopped. */
    public static Read read(Opener opener, Lookup lookup, BooleanSupplier cancelled, long maxBytes) {
        Counting counted = null;
        String digest;
        try (InputStream raw = opener.open()) {
            if (raw == null) return Read.stopped(ScanReport.incomplete(Reason.UNAVAILABLE, 0, null));
            counted = new Counting(raw);
            digest = DigestScanner.hash(counted, maxBytes, cancelled);
        } catch (DigestScanner.SizeLimit ex) {
            return Read.stopped(stopped(Reason.OVERSIZE, counted, cancelled));
        } catch (DigestScanner.Stalled ex) {
            return Read.stopped(stopped(Reason.STALLED, counted, cancelled));
        } catch (InterruptedIOException ex) {
            return Read.stopped(stopped(Reason.CANCELLED, counted, cancelled));
        } catch (FileNotFoundException ex) {
            return Read.stopped(stopped(Reason.UNAVAILABLE, counted, cancelled));
        } catch (SecurityException ex) {
            return Read.stopped(stopped(Reason.ACCESS_DENIED, counted, cancelled));
        } catch (IOException | RuntimeException ex) {
            // Closing a stream to unblock a cancelled read surfaces here; cancellation takes precedence.
            return Read.stopped(stopped(Reason.READ_ERROR, counted, cancelled));
        }
        return lookUp(digest, counted.count, lookup, cancelled);
    }

    /**
     * Looks up a file that was read whole elsewhere, such as an archive member (issue 11.1), as {@link #read} looks up a
     * file it hashed itself: nothing is looked up once the check is cancelled, and a database that cannot answer, or
     * cannot name itself as a source, stamps no verdict. [sha256] must describe exactly [bytes] bytes read whole.
     */
    public static Read lookUp(String sha256, long bytes, Lookup lookup, BooleanSupplier cancelled) {
        if (sha256 == null || !SHA256.matcher(sha256).matches()) throw new IllegalArgumentException("Not a SHA-256 digest");
        if (bytes < 0) throw new IllegalArgumentException("Negative byte count");
        if (cancelled.getAsBoolean()) return Read.stopped(ScanReport.incomplete(Reason.CANCELLED, bytes, null));
        LookupResult hit;
        try {
            hit = lookup.lookup(sha256);
        } catch (Exception ex) {
            return Read.stopped(ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, bytes, null));
        }
        if (cancelled.getAsBoolean()) return Read.stopped(ScanReport.incomplete(Reason.CANCELLED, bytes, hit.database));
        Observation listing;
        try {
            // Checked whether or not the database lists the file: a database that cannot name itself as a source
            // stamps no verdict at all.
            listing = new Observation(Kind.EXACT_FILE, Category.SURVEILLANCE, hit.database.source, sha256,
                hit.database.source, null);
        } catch (IllegalArgumentException ex) {
            return Read.stopped(ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, bytes, null));
        }
        return new Read(null, sha256, bytes, hit.database, hit.listed || hit.withdrawn ? listing : null,
            hit.withdrawn ? Set.of(new Withdrawal(listing.source, listing.evidenceId)) : Set.of());
    }

    private static ScanReport stopped(Reason reason, Counting counted, BooleanSupplier cancelled) {
        long bytes = counted == null ? 0 : counted.count;
        return ScanReport.incomplete(cancelled.getAsBoolean() ? Reason.CANCELLED : reason, bytes, null);
    }
}
