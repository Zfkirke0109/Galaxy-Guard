package com.zfkirke0109.threatscanner.engine;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/** A result is available only after the entire stream has reached EOF within its budget. */
public final class DigestScanner {
    public static final long MAX_BYTES = 256L * 1024 * 1024;
    public static final String SELF_TEST = "67dab3537b6f269fb8029636396f76ccfb0743f25ab7cde350e1b0d52ebacb07";
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private DigestScanner() {}

    public enum Outcome { TEST_MARKER, SOURCE_LISTED, NO_KNOWN_MATCH }

    public static final class SizeLimit extends IOException {
        public SizeLimit() { super("Read limit exceeded"); }
    }

    /** The provider stopped before the end of the file: it returned zero bytes, or the file is known to be longer. */
    public static final class Stalled extends IOException {
        public Stalled() { super("The provider stopped before the end of the file"); }
    }

    public static String hash(InputStream input, long maxBytes, BooleanSupplier cancelled)
            throws IOException {
        if (maxBytes < 0) throw new IllegalArgumentException("maxBytes must be nonnegative");
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new AssertionError(ex);
        }
        byte[] buffer = new byte[64 * 1024];
        long total = 0;
        while (true) {
            if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                throw new InterruptedIOException("Scan cancelled");
            }
            // Read at most one byte over the limit, including for unknown-length providers.
            long remaining = maxBytes - total;
            int request = remaining >= buffer.length ? buffer.length : (int) remaining + 1;
            int count = input.read(buffer, 0, request);
            if (count < 0) break;
            if (count == 0) throw new Stalled();
            if (count > maxBytes - total) throw new SizeLimit();
            total += count;
            digest.update(buffer, 0, count);
        }
        if (cancelled.getAsBoolean()) throw new InterruptedIOException("Scan cancelled");
        byte[] bytes = digest.digest();
        char[] encoded = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xff;
            encoded[2 * i] = HEX[value >>> 4];
            encoded[2 * i + 1] = HEX[value & 15];
        }
        return new String(encoded);
    }

    public static Outcome classify(String sha256, Predicate<String> sourceContains) {
        if (sha256 == null || !sha256.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Expected a lowercase SHA-256 digest");
        }
        if (SELF_TEST.equals(sha256)) return Outcome.TEST_MARKER;
        return sourceContains.test(sha256) ? Outcome.SOURCE_LISTED : Outcome.NO_KNOWN_MATCH;
    }
}
