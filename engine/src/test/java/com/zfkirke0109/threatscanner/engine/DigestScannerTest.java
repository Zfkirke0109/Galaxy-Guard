package com.zfkirke0109.threatscanner.engine;

import static com.zfkirke0109.threatscanner.engine.Check.fails;
import static com.zfkirke0109.threatscanner.engine.Check.that;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

/** The original twelve handoff checks for the digest core, unchanged in substance. */
public final class DigestScannerTest {
    private static final String ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    private static final String EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static ByteArrayInputStream bytes(String value) {
        return new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8));
    }

    public static void testInclusiveLimitAndEmptyInput() throws Exception {
        that(DigestScanner.hash(bytes("abc"), 3, () -> false).equals(ABC), "abc digest at exact limit");
        that(DigestScanner.hash(bytes(""), 0, () -> false).equals(EMPTY), "empty digest at zero limit");
        fails(DigestScanner.SizeLimit.class, () -> DigestScanner.hash(bytes("abc"), 2, () -> false));
        fails(IllegalArgumentException.class, () -> DigestScanner.hash(bytes(""), -1, () -> false));
    }

    public static void testCancellationAndFaults() throws Exception {
        fails(InterruptedIOException.class, () -> DigestScanner.hash(bytes("abc"), 3, () -> true));
        AtomicInteger checks = new AtomicInteger();
        fails(InterruptedIOException.class, () -> DigestScanner.hash(
            new ByteArrayInputStream(new byte[128 * 1024]), 128 * 1024, () -> checks.incrementAndGet() > 1));
        InputStream faulty = new InputStream() {
            @Override public int read() throws IOException { throw new IOException("fault"); }
        };
        fails(IOException.class, () -> DigestScanner.hash(faulty, 1, () -> false));
    }

    public static void testClassification() throws Exception {
        String marker = DigestScanner.hash(bytes("Android Threat Scanner benign self-test v1\n"), 128, () -> false);
        that(DigestScanner.classify(marker, h -> false) == DigestScanner.Outcome.TEST_MARKER, "marker");
        that(DigestScanner.classify(ABC, h -> true) == DigestScanner.Outcome.SOURCE_LISTED, "listed");
        that(DigestScanner.classify(ABC, h -> false) == DigestScanner.Outcome.NO_KNOWN_MATCH, "no match");
        fails(IllegalArgumentException.class, () -> DigestScanner.classify("abc", h -> false));
    }

    public static void testStalledProvider() throws Exception {
        InputStream stalled = new ByteArrayInputStream(new byte[3]) {
            @Override public int read(byte[] b, int offset, int length) { return 0; }
        };
        fails(IOException.class, () -> DigestScanner.hash(stalled, 3, () -> false));
        fails(DigestScanner.Stalled.class, () -> DigestScanner.hash(stalled, 3, () -> false));
    }
}
