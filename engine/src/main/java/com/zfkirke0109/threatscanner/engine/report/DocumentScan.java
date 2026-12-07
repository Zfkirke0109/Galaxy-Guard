package com.zfkirke0109.threatscanner.engine.report;

import com.zfkirke0109.threatscanner.engine.DigestScanner;
import com.zfkirke0109.threatscanner.engine.policy.Category;
import com.zfkirke0109.threatscanner.engine.policy.Decision;
import com.zfkirke0109.threatscanner.engine.policy.EvidencePolicy;
import com.zfkirke0109.threatscanner.engine.policy.Kind;
import com.zfkirke0109.threatscanner.engine.policy.Observation;
import com.zfkirke0109.threatscanner.engine.policy.Subject;
import java.io.FileNotFoundException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;

/**
 * Hashes one selected document and checks the whole-file digest. Maps every way a read can stop to its own
 * {@link Reason}. The lookup runs only after EOF within budget and without cancellation. The verdict comes from
 * {@link EvidencePolicy}, the table every verdict comes from.
 */
public final class DocumentScan {
    /** The project's harmless test file, as evidence of its own: an exact file, never a threat. */
    private static final Observation SELF_TEST_MARKER =
        new Observation(Kind.EXACT_FILE, Category.TEST_MARKER, "project-self-test", "self-test-v1", "project", null);
    public static final Evidence SELF_TEST_EVIDENCE = SELF_TEST_MARKER.toEvidence();

    private DocumentScan() {}

    /** Opens the document. May return null when the provider has nothing to open. */
    public interface Opener { InputStream open() throws IOException; }

    public interface Lookup { LookupResult lookup(String sha256) throws Exception; }

    public static final class LookupResult {
        public final boolean listed;
        public final DatabaseIdentity database;

        public LookupResult(boolean listed, DatabaseIdentity database) {
            if (database == null) throw new IllegalArgumentException("A lookup names its database");
            this.listed = listed;
            this.database = database;
        }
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

    public static ScanReport run(Opener opener, Lookup lookup, BooleanSupplier cancelled, long maxBytes) {
        Counting counted = null;
        String digest;
        try (InputStream raw = opener.open()) {
            if (raw == null) return ScanReport.incomplete(Reason.UNAVAILABLE, 0, null);
            counted = new Counting(raw);
            digest = DigestScanner.hash(counted, maxBytes, cancelled);
        } catch (DigestScanner.SizeLimit ex) {
            return stopped(Reason.OVERSIZE, counted, cancelled);
        } catch (DigestScanner.Stalled ex) {
            return stopped(Reason.STALLED, counted, cancelled);
        } catch (InterruptedIOException ex) {
            return stopped(Reason.CANCELLED, counted, cancelled);
        } catch (FileNotFoundException ex) {
            return stopped(Reason.UNAVAILABLE, counted, cancelled);
        } catch (SecurityException ex) {
            return stopped(Reason.ACCESS_DENIED, counted, cancelled);
        } catch (IOException | RuntimeException ex) {
            // Closing a stream to unblock a cancelled read surfaces here; cancellation takes precedence.
            return stopped(Reason.READ_ERROR, counted, cancelled);
        }
        long bytes = counted.count;
        if (cancelled.getAsBoolean()) return ScanReport.incomplete(Reason.CANCELLED, bytes, null);
        LookupResult hit;
        try {
            hit = lookup.lookup(digest);
        } catch (Exception ex) {
            return ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, bytes, null);
        }
        if (cancelled.getAsBoolean()) return ScanReport.incomplete(Reason.CANCELLED, bytes, hit.database);
        Observation listing;
        try {
            // Checked whether or not the database lists the file: a database that cannot name itself as a source
            // stamps no verdict at all.
            listing = new Observation(Kind.EXACT_FILE, Category.SURVEILLANCE, hit.database.source, digest,
                hit.database.source, null);
        } catch (IllegalArgumentException ex) {
            return ScanReport.incomplete(Reason.DATABASE_UNAVAILABLE, bytes, null);
        }
        List<Observation> observations = new ArrayList<>(2);
        if (DigestScanner.SELF_TEST.equals(digest)) observations.add(SELF_TEST_MARKER);
        if (hit.listed) observations.add(listing);
        Decision decision =
            EvidencePolicy.decide(Subject.file(digest), observations, Set.of(), List.of(), System.currentTimeMillis());
        return ScanReport.complete(decision.verdict, digest, bytes, hit.database, decision.reportEvidence(),
            decision.flags);
    }

    private static ScanReport stopped(Reason reason, Counting counted, BooleanSupplier cancelled) {
        long bytes = counted == null ? 0 : counted.count;
        return ScanReport.incomplete(cancelled.getAsBoolean() ? Reason.CANCELLED : reason, bytes, null);
    }
}
