package com.zfkirke0109.threatscanner.update;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/** Reads publisher/release/vectors/steps.tsv and runs one step through the bridge. */
final class VectorSteps {
    static final String BASE = "https://vectors.invalid/";
    static final long MAX_TARGET_BYTES = 1 << 20;

    record Step(String vector, int number, String repository, String target, String expect, String sha256) {
        /** "accept <sha256>" or "reject": what {@link #run} must start with. */
        String expected() {
            return expect.equals("accept") ? "accept " + sha256 : "reject";
        }
    }

    private VectorSteps() {}

    static Path vectors() {
        return Path.of(System.getProperty("tuf.vectors"));
    }

    static void loadLibrary() {
        System.load(System.getProperty("tuf.bridge.library"));
    }

    static List<Step> read() throws IOException {
        List<String> lines = Files.readAllLines(vectors().resolve("steps.tsv"), StandardCharsets.US_ASCII);
        if (!lines.get(0).equals("vector\tstep\trepository\ttarget\texpect\tsha256")) {
            throw new IOException("Unexpected steps.tsv header");
        }
        List<Step> steps = new ArrayList<>();
        for (String line : lines.subList(1, lines.size())) {
            String[] f = line.split("\t", -1);
            steps.add(new Step(f[0], Integer.parseInt(f[1]), f[2], f[3], f[4], f[5]));
        }
        return steps;
    }

    static Step find(String vector, int number) throws IOException {
        return read().stream().filter(s -> s.vector().equals(vector) && s.number() == number).findFirst()
                .orElseThrow(() -> new IOException("No step " + vector + "/" + number));
    }

    /** Serves one repository state from disk; anything else is "not found". Counts its calls. */
    static TufBridge.Fetcher fetcher(Path repository, AtomicInteger calls) {
        Path base = repository.toAbsolutePath().normalize();
        return (url, maxBytes) -> {
            calls.incrementAndGet();
            if (!url.startsWith(BASE)) {
                return null;
            }
            Path file = base.resolve(url.substring(BASE.length())).normalize();
            if (!file.startsWith(base) || !Files.isRegularFile(file)) {
                return null;
            }
            try (InputStream in = Files.newInputStream(file)) {
                return in.readNBytes((int) Math.min(Integer.MAX_VALUE - 8, maxBytes + 1));
            }
        };
    }

    /** Runs one step against the datastore and returns "accept <sha256>" or "reject <kind>". */
    static String run(Step step, Path datastore) throws IOException {
        Path vector = vectors().resolve(step.vector());
        byte[] root = Files.readAllBytes(vector.resolve("trusted_root.json"));
        try {
            byte[][] targets = TufBridge.refreshAndFetch(root, datastore.toString(), BASE + "metadata/",
                    BASE + "targets/", new String[] {step.target()}, MAX_TARGET_BYTES,
                    fetcher(vector.resolve(step.repository()), new AtomicInteger()));
            return "accept " + sha256(targets[0]);
        } catch (TufBridge.TufException e) {
            return "reject " + e.kind();
        }
    }

    static String sha256(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
