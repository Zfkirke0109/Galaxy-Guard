package com.zfkirke0109.threatscanner.update;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** The local parts of the conformance client: target file names, the metadata mirror the suite inspects, and its clock. */
public class ConformanceClientTest {
    @Rule public TemporaryFolder tmp = new TemporaryFolder();

    @Test
    public void targetFileNamesNeverFormAPath() {
        for (String name : List.of("..", ".", "../x", "a/b.txt", "/abs", "a\\b", "%2E%2E")) {
            String file = ConformanceClient.fileName(name);
            assertFalse(name, file.contains("/") || file.contains("\\") || file.contains("."));
            assertFalse(name, file.isEmpty());
        }
        assertEquals("a%2Fb%2Etxt", ConformanceClient.fileName("a/b.txt"));
    }

    @Test
    public void mirrorCopiesTrustedRolesAndDropsStaleOnes() throws Exception {
        Path metadata = tmp.newFolder("metadata").toPath();
        Path datastore = tmp.newFolder("datastore").toPath();
        Files.writeString(metadata.resolve("root.json"), "initial");
        ConformanceClient.mirror(datastore, metadata);
        assertEquals("initial", Files.readString(metadata.resolve("root.json")));

        Files.writeString(datastore.resolve("root.json"), "root 2");
        Files.writeString(datastore.resolve("timestamp.json"), "timestamp");
        Files.writeString(datastore.resolve("latest_known_time.json"), "time");
        Files.writeString(datastore.resolve("verified_time"), "time");
        Files.writeString(metadata.resolve("snapshot.json"), "stale");
        ConformanceClient.mirror(datastore, metadata);

        assertArrayEquals(new String[] {"root.json", "timestamp.json"}, jsonFiles(metadata));
        assertEquals("root 2", Files.readString(metadata.resolve("root.json")));
        assertFalse(Files.exists(metadata.resolve("verified_time")));
    }

    /** The suite gives several calls the same time, so one can start at a time before the last one ended. */
    @Test(timeout = 60_000)
    public void aCallWaitsUntilTheClockHasPassedTheLastOne() throws Exception {
        Path valid = VectorSteps.vectors().resolve("valid");
        String metadata = tmp.newFolder("metadata").toString();
        Path stored = Path.of(metadata, ".bridge", "datastore", "verified_time");
        HttpServer server = serve(valid.resolve("step-1"));
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/metadata/";
            String[] refresh = {"--metadata-url", url, "--metadata-dir", metadata, "refresh"};
            assertEquals(0, ConformanceClient.run(
                    new String[] {"--metadata-dir", metadata, "init", valid.resolve("trusted_root.json").toString()}));
            assertEquals(0, ConformanceClient.run(refresh));

            Instant last = Instant.now().plusSeconds(2);
            Files.writeString(stored, "\"" + last + "\"");
            assertEquals(0, ConformanceClient.run(refresh));
            assertFalse(Instant.now().isBefore(last));

            // A clock that is further behind is the bridge's to refuse.
            Files.writeString(stored, "\"" + Instant.now().plusSeconds(3_600) + "\"");
            assertEquals("clock", assertThrows(TufBridge.TufException.class, () -> ConformanceClient.run(refresh)).kind());
        } finally {
            server.stop(0);
        }
    }

    private static HttpServer serve(Path repository) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            Path file = repository.resolve(exchange.getRequestURI().getPath().substring(1));
            if (Files.isRegularFile(file)) {
                exchange.sendResponseHeaders(200, Files.size(file));
                Files.copy(file, exchange.getResponseBody());
            } else {
                exchange.sendResponseHeaders(404, -1);
            }
            exchange.close();
        });
        server.start();
        return server;
    }

    private static String[] jsonFiles(Path dir) throws Exception {
        try (Stream<Path> files = Files.list(dir)) {
            return files.map(p -> p.getFileName().toString()).filter(n -> n.endsWith(".json")).sorted()
                    .toArray(String[]::new);
        }
    }
}
