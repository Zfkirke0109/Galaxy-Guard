package com.zfkirke0109.threatscanner.update;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** The local parts of the conformance client: target file names and the metadata mirror the suite inspects. */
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
        Files.writeString(metadata.resolve("snapshot.json"), "stale");
        ConformanceClient.mirror(datastore, metadata);

        assertArrayEquals(new String[] {"root.json", "timestamp.json"}, jsonFiles(metadata));
        assertEquals("root 2", Files.readString(metadata.resolve("root.json")));
        assertTrue(Files.exists(datastore.resolve("latest_known_time.json")));
    }

    private static String[] jsonFiles(Path dir) throws Exception {
        try (Stream<Path> files = Files.list(dir)) {
            return files.map(p -> p.getFileName().toString()).filter(n -> n.endsWith(".json")).sorted()
                    .toArray(String[]::new);
        }
    }
}
