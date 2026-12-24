package com.zfkirke0109.threatscanner.update;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** Issue 03.2: the tough bridge reaches the python-tuf reference outcome for every vector step. */
public class TufBridgeVectorTest {
    /** The bridge's own file, and the one tough writes before it has verified anything. */
    private static final String VERIFIED_TIME = "verified_time";
    private static final String NOTED_TIME = "latest_known_time.json";
    private static final String NOT_YET = "\"2999-01-01T00:00:00Z\"";

    @Rule public TemporaryFolder tmp = new TemporaryFolder();

    @BeforeClass
    public static void load() {
        VectorSteps.loadLibrary();
    }

    @Test
    public void everyStepMatchesThePythonTufReference() throws IOException {
        // One datastore per vector: later steps see what earlier steps trusted.
        Map<String, Path> datastores = new HashMap<>();
        List<String> mismatches = new ArrayList<>();
        List<VectorSteps.Step> steps = VectorSteps.read();
        for (VectorSteps.Step step : steps) {
            Path datastore = datastores.get(step.vector());
            if (datastore == null) {
                datastore = tmp.newFolder(step.vector()).toPath();
                datastores.put(step.vector(), datastore);
            }
            String outcome = VectorSteps.run(step, datastore);
            if (!outcome.startsWith(step.expected())) {
                mismatches.add(step.vector() + "/" + step.repository() + ": expected " + step.expected() + ", got "
                        + outcome);
            }
        }
        assertEquals(16, steps.size());
        assertEquals(List.of(), mismatches);
    }

    @Test
    public void rejectedStepsFailVerificationNotTheHarness() throws IOException {
        // A reject must come from TUF checks, not from a missing file or a bad argument in the test itself.
        List<String> kinds = new ArrayList<>();
        Map<String, Path> datastores = new HashMap<>();
        for (VectorSteps.Step step : VectorSteps.read()) {
            Path datastore = datastores.get(step.vector());
            if (datastore == null) {
                datastore = tmp.newFolder("kinds-" + step.vector()).toPath();
                datastores.put(step.vector(), datastore);
            }
            String outcome = VectorSteps.run(step, datastore);
            if (step.expect().equals("reject")) {
                kinds.add(step.vector() + "=" + outcome.substring("reject ".length()));
            }
        }
        for (String kind : kinds) {
            assertTrue(kind, kind.endsWith("=rejected") || kind.equals("target_unlisted=not_listed")
                    || kind.equals("timestamp_expired=expired"));
        }
        assertTrue(kinds.toString(), kinds.contains("timestamp_expired=expired"));
    }

    @Test
    public void aClockBehindTheLastVerifiedRefreshIsItsOwnFailure() throws Exception {
        // The bridge keeps the time of the last refresh that verified; a clock earlier than that cannot verify freshness.
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        Path store = tmp.newFolder().toPath();
        TufBridge.Fetcher fetcher = VectorSteps.fetcher(valid.resolve("step-1"), new AtomicInteger());
        Instant before = Instant.now();
        refresh(root, store, fetcher);
        Path verified = store.resolve(VERIFIED_TIME);
        String text = Files.readString(verified);
        Instant time = Instant.parse(text.replace("\"", ""));
        assertTrue(text, !time.isBefore(before) && !time.isAfter(Instant.now()));
        assertEquals("tough's own file stays for the rest of the refresh", text, Files.readString(store.resolve(NOTED_TIME)));
        Files.writeString(verified, NOT_YET);
        assertKind("clock", () -> refresh(root, store, fetcher));
        assertEquals(NOT_YET, Files.readString(verified));
    }

    /**
     * tough notes the time at the start of every refresh. One that began while the clock ran ahead, and then failed or
     * was cut off, leaves a time there that has not come yet. It must not stop the refreshes after it.
     */
    @Test
    public void aTimeThatNoRefreshVerifiedDoesNotCount() throws Exception {
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        Path store = tmp.newFolder().toPath();
        TufBridge.Fetcher fetcher = VectorSteps.fetcher(valid.resolve("step-1"), new AtomicInteger());
        Path noted = store.resolve(NOTED_TIME);
        // Before anything has verified, and after.
        for (int i = 0; i < 2; i++) {
            Files.writeString(noted, NOT_YET);
            refresh(root, store, fetcher);
        }
    }

    @Test
    public void onlyMetadataThatVerifiedMoveTheVerifiedTime() throws Exception {
        byte[] root = Files.readAllBytes(VectorSteps.vectors().resolve("timestamp_rollback/trusted_root.json"));
        Path store = tmp.newFolder().toPath();
        Path verified = store.resolve(VERIFIED_TIME);
        TufBridge.Fetcher offline = (url, max) -> {
            throw new IOException("network down");
        };
        assertKind("transport", () -> refresh(root, store, offline));
        assertFalse(Files.exists(verified));

        VectorSteps.Step accepted = VectorSteps.find("timestamp_rollback", 1);
        assertEquals(accepted.expected(), VectorSteps.run(accepted, store));
        String first = Files.readString(verified);
        assertKind("transport", () -> refresh(root, store, offline));
        assertEquals("reject rejected", VectorSteps.run(VectorSteps.find("timestamp_rollback", 2), store));
        assertEquals(first, Files.readString(verified));

        assertEquals(accepted.expected(), VectorSteps.run(accepted, store));
        assertTrue(first, first.compareTo(Files.readString(verified)) < 0);
        // A target that fails takes nothing back: the metadata that list it verified.
        Path other = tmp.newFolder().toPath();
        assertEquals("reject rejected", VectorSteps.run(VectorSteps.find("target_hash_mismatch", 1), other));
        assertTrue(Files.exists(other.resolve(VERIFIED_TIME)));
    }

    /** A phone that lost power while the file was written must not lose its updates. */
    @Test
    public void aVerifiedTimeCutShortIsWrittenAgain() throws Exception {
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        Path store = tmp.newFolder().toPath();
        Path verified = store.resolve(VERIFIED_TIME);
        for (String cut : List.of("", "\"2999-01-")) {
            Files.writeString(verified, cut);
            refresh(root, store, VectorSteps.fetcher(valid.resolve("step-1"), new AtomicInteger()));
            assertTrue(cut, Instant.parse(Files.readString(verified).replace("\"", "")).isBefore(Instant.now()));
        }
    }

    @Test
    public void aVerifiedTimeThatCannotBeReadFailsTheRefresh() throws Exception {
        // Taking it for absent would drop the check against a clock that went back. A link to itself cannot be read,
        // not even by root, while a new file could take its place.
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        Path store = tmp.newFolder().toPath();
        AtomicInteger calls = new AtomicInteger();
        Files.createSymbolicLink(store.resolve(VERIFIED_TIME), Path.of(VERIFIED_TIME));
        assertKind("internal", () -> refresh(root, store, VectorSteps.fetcher(valid.resolve("step-1"), calls)));
        assertEquals(0, calls.get());
    }

    @Test
    public void aVerifiedTimeThatCannotBeKeptFailsTheRefresh() throws Exception {
        // Without it, a later refresh could not tell that the clock went back.
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        TufBridge.Fetcher fetcher = VectorSteps.fetcher(valid.resolve("step-1"), new AtomicInteger());
        for (String inTheWay : List.of(VERIFIED_TIME, VERIFIED_TIME + ".partial", NOTED_TIME)) {
            Path store = tmp.newFolder().toPath();
            Files.createDirectories(store.resolve(inTheWay).resolve("full"));
            assertKind("internal", () -> refresh(root, store, fetcher));
        }
    }

    @Test
    public void trustedExpiryReadsWhatTheLastRefreshVerified() throws Exception {
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        Path store = tmp.newFolder().toPath();
        assertArrayEquals(new String[4], TufBridge.trustedExpiry(store.toString()));
        assertNull(TufBridge.trustedUntil(store.toString()));
        refresh(root, store, VectorSteps.fetcher(valid.resolve("step-1"), new AtomicInteger()));
        String until = "2099-12-31T00:00:00Z";
        assertArrayEquals(new String[] {until, until, until, until}, TufBridge.trustedExpiry(store.toString()));
        assertEquals(Instant.parse(until), TufBridge.trustedUntil(store.toString()));
        // A role that is not trusted yet means there is no complete trusted state.
        Files.delete(store.resolve("snapshot.json"));
        assertNull(TufBridge.trustedUntil(store.toString()));
        assertKind("invalid_argument", () -> TufBridge.trustedExpiry(null));
    }

    private static byte[][] refresh(byte[] root, Path store, TufBridge.Fetcher fetcher) throws TufBridge.TufException {
        return TufBridge.refreshAndFetch(root, store.toString(), VectorSteps.BASE + "metadata/",
                VectorSteps.BASE + "targets/", new String[0], 1024, fetcher);
    }

    @Test
    public void badArgumentsFailBeforeAnyDownload() throws IOException {
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        AtomicInteger calls = new AtomicInteger();
        TufBridge.Fetcher fetcher = VectorSteps.fetcher(valid.resolve("step-1"), calls);
        String store = tmp.newFolder().toString();
        String base = VectorSteps.BASE;
        assertKind("invalid_argument", () -> TufBridge.refreshAndFetch(root, store, "http://vectors.invalid/metadata/",
                base + "targets/", new String[] {"catalog.json"}, 1024, fetcher));
        assertKind("invalid_argument", () -> TufBridge.refreshAndFetch(root, store, base + "metadata/",
                base + "targets/", new String[] {"../catalog.json"}, 1024, fetcher));
        assertKind("invalid_argument", () -> TufBridge.refreshAndFetch(root, store, base + "metadata/",
                base + "targets/", new String[] {"catalog.json"}, 0, fetcher));
        assertKind("invalid_argument", () -> TufBridge.refreshAndFetch(null, store, base + "metadata/",
                base + "targets/", new String[] {"catalog.json"}, 1024, fetcher));
        assertKind("invalid_argument", () -> TufBridge.refreshAndFetch(root, store, base + "metadata/",
                base + "targets/", new String[] {"catalog.json", "../catalog.json"}, 1024, fetcher));
        assertKind("invalid_argument", () -> TufBridge.refreshAndFetch(root, store, base + "metadata/",
                base + "targets/", new String[] {"catalog.json", null}, 1024, fetcher));
        assertKind("invalid_argument", () -> TufBridge.refreshAndFetch(root, store, base + "metadata/",
                base + "targets/", null, 1024, fetcher));
        assertEquals(0, calls.get());
    }

    @Test
    public void anEmptyTargetListOnlyRefreshes() throws Exception {
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        List<String> urls = new ArrayList<>();
        Path store = tmp.newFolder().toPath();
        byte[][] targets = TufBridge.refreshAndFetch(root, store.toString(), VectorSteps.BASE + "metadata/",
                VectorSteps.BASE + "targets/", new String[0], 1024, logging(valid.resolve("step-1"), urls));
        assertEquals(0, targets.length);
        assertTrue(urls.toString(), urls.stream().anyMatch(u -> u.endsWith("/timestamp.json")));
        assertTrue(urls.toString(), urls.stream().noneMatch(u -> u.contains("/targets/")));
        assertTrue(Files.isRegularFile(store.resolve("timestamp.json")));
    }

    @Test
    public void severalTargetsShareOneRefresh() throws Exception {
        // Issue 06 reads a catalog and its record files; they must come from one trusted metadata state.
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        List<String> urls = new ArrayList<>();
        byte[][] targets = TufBridge.refreshAndFetch(root, tmp.newFolder().toString(), VectorSteps.BASE + "metadata/",
                VectorSteps.BASE + "targets/", new String[] {"catalog.json", "catalog.json"}, 1024,
                logging(valid.resolve("step-1"), urls));
        String expected = VectorSteps.find("valid", 1).sha256();
        assertEquals(2, targets.length);
        assertEquals(expected, VectorSteps.sha256(targets[0]));
        assertEquals(expected, VectorSteps.sha256(targets[1]));
        assertEquals(urls.toString(), 1, urls.stream().filter(u -> u.endsWith("/timestamp.json")).count());
    }

    @Test
    public void aTargetOverTheCallersCapIsNotDownloaded() throws IOException {
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        List<String> urls = new ArrayList<>();
        TufBridge.Fetcher files = VectorSteps.fetcher(valid.resolve("step-1"), new AtomicInteger());
        TufBridge.Fetcher fetcher = (url, max) -> {
            urls.add(url);
            return files.fetch(url, max);
        };
        assertKind("too_large", () -> TufBridge.refreshAndFetch(root, tmp.newFolder().toString(),
                VectorSteps.BASE + "metadata/", VectorSteps.BASE + "targets/", new String[] {"catalog.json"}, 10, fetcher));
        assertTrue(urls.toString(), urls.stream().noneMatch(u -> u.contains("/targets/")));
    }

    @Test
    public void aFetcherExceptionIsATransportFailure() throws IOException {
        byte[] root = Files.readAllBytes(VectorSteps.vectors().resolve("valid/trusted_root.json"));
        assertKind("transport", () -> TufBridge.refreshAndFetch(root, tmp.newFolder().toString(),
                VectorSteps.BASE + "metadata/", VectorSteps.BASE + "targets/", new String[] {"catalog.json"}, 1024,
                (url, max) -> {
                    throw new IOException("network down");
                }));
    }

    @Test
    public void anOversizedResponseIsRefused() throws IOException {
        Path valid = VectorSteps.vectors().resolve("valid");
        byte[] root = Files.readAllBytes(valid.resolve("trusted_root.json"));
        assertKind("transport", () -> TufBridge.refreshAndFetch(root, tmp.newFolder().toString(),
                VectorSteps.BASE + "metadata/", VectorSteps.BASE + "targets/", new String[] {"catalog.json"}, 1024,
                (url, max) -> new byte[(int) max + 1]));
    }

    /** Serves one repository state from disk and records every URL asked for. */
    private static TufBridge.Fetcher logging(Path repository, List<String> urls) {
        TufBridge.Fetcher files = VectorSteps.fetcher(repository, new AtomicInteger());
        return (url, max) -> {
            urls.add(url);
            return files.fetch(url, max);
        };
    }

    private interface Call {
        Object run() throws Exception;
    }

    private static void assertKind(String kind, Call call) {
        TufBridge.TufException e = assertThrows(TufBridge.TufException.class, call::run);
        assertEquals(e.getMessage(), kind, e.kind());
    }
}
