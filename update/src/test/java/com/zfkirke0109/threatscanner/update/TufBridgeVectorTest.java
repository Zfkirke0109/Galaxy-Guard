package com.zfkirke0109.threatscanner.update;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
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
            assertTrue(kind, kind.endsWith("=rejected") || kind.equals("target_unlisted=not_listed"));
        }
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
