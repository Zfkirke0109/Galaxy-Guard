package com.zfkirke0109.threatscanner.engine;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

public final class EngineSelfTest {
    private static int passed;
    private static ByteArrayInputStream bytes(String value) {
        return new ByteArrayInputStream(value.getBytes(StandardCharsets.UTF_8));
    }

    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("Failed case " + (passed + 1));
        passed++;
    }
    private interface Checked { void run() throws Exception; }
    private static void fails(Class<? extends Exception> kind, Checked task) throws Exception {
        try { task.run(); }
        catch (Exception ex) {
            if (!kind.isInstance(ex)) throw ex;
            passed++;
            return;
        }
        throw new AssertionError("Expected " + kind.getSimpleName());
    }

    public static void main(String[] args) throws Exception {
        String abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        String empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        check(DigestScanner.hash(bytes("abc"), 3, () -> false).equals(abc));
        check(DigestScanner.hash(bytes(""), 0, () -> false).equals(empty));
        fails(DigestScanner.SizeLimit.class, () -> DigestScanner.hash(bytes("abc"), 2, () -> false));
        fails(IllegalArgumentException.class, () -> DigestScanner.hash(bytes(""), -1, () -> false));
        fails(InterruptedIOException.class, () -> DigestScanner.hash(bytes("abc"), 3, () -> true));
        AtomicInteger checks = new AtomicInteger();
        fails(InterruptedIOException.class, () -> DigestScanner.hash(
            new ByteArrayInputStream(new byte[128 * 1024]), 128 * 1024, () -> checks.incrementAndGet() > 1));
        InputStream faulty = new InputStream() { public int read() throws IOException { throw new IOException("fault"); } };
        fails(IOException.class, () -> DigestScanner.hash(faulty, 1, () -> false));
        String marker = DigestScanner.hash(bytes("Android Threat Scanner benign self-test v1\n"), 128, () -> false);
        check(DigestScanner.classify(marker, h -> false) == DigestScanner.Outcome.TEST_MARKER);
        check(DigestScanner.classify(abc, h -> true) == DigestScanner.Outcome.SOURCE_LISTED);
        check(DigestScanner.classify(abc, h -> false) == DigestScanner.Outcome.NO_KNOWN_MATCH);
        fails(IllegalArgumentException.class, () -> DigestScanner.classify("abc", h -> false));
        InputStream stalled = new ByteArrayInputStream(new byte[3]) {
            @Override public int read(byte[] b, int offset, int length) { return 0; }
        };
        fails(IOException.class, () -> DigestScanner.hash(stalled, 3, () -> false));
        System.out.println(passed + " Java engine checks passed");
    }
}
