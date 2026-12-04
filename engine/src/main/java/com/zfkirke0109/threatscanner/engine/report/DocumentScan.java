package com.zfkirke0109.threatscanner.engine.report;

import com.zfkirke0109.threatscanner.engine.DigestScanner;
import java.io.FileNotFoundException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.util.List;
import java.util.function.BooleanSupplier;

/**
 * Hashes one selected document and checks the whole-file digest. Maps every way a read can stop to its own
 * {@link Reason}. The lookup runs only after EOF within budget and without cancellation.
 */
public final class DocumentScan {
    public static final Evidence SELF_TEST_EVIDENCE =
        new Evidence("project-self-test", "self-test-v1", Evidence.EXACT_HASH, "test-marker");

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
        if (DigestScanner.SELF_TEST.equals(digest)) {
            return ScanReport.complete(Verdict.SELF_TEST, digest, bytes, hit.database, List.of(SELF_TEST_EVIDENCE));
        }
        if (hit.listed) {
            Evidence listed = new Evidence(hit.database.source, digest, Evidence.EXACT_HASH, "surveillance-associated");
            return ScanReport.complete(Verdict.REVIEW, digest, bytes, hit.database, List.of(listed));
        }
        return ScanReport.complete(Verdict.NO_KNOWN_MATCH, digest, bytes, hit.database, List.of());
    }

    private static ScanReport stopped(Reason reason, Counting counted, BooleanSupplier cancelled) {
        long bytes = counted == null ? 0 : counted.count;
        return ScanReport.incomplete(cancelled.getAsBoolean() ? Reason.CANCELLED : reason, bytes, null);
    }
}
