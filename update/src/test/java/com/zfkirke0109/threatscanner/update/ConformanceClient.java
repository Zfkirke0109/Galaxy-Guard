package com.zfkirke0109.threatscanner.update;

import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * The client-under-test CLI of the upstream TUF conformance suite
 * (github.com/theupdateframework/tuf-conformance, CLIENT-CLI.md), built on {@link TufBridge} so the suite
 * exercises the JNI path the app uses.
 *
 * <ul>
 *   <li>{@code init} keeps the trusted root as this client's "shipped" root in {@code METADATA_DIR/.bridge}.
 *   <li>The bridge's datastore is {@code METADATA_DIR/.bridge/datastore}. After every call the trusted role
 *       files there are mirrored into {@code METADATA_DIR}, which is what the suite inspects.
 *   <li>The bridge takes https base URLs only. This client passes fixed https URLs, and its fetcher maps them onto
 *       the suite's local http server.
 *   <li>The suite can give several calls the same time, so one can start at a time before the last one ended. The
 *       bridge refuses a clock that went back, so this client first waits until its clock has caught up.
 * </ul>
 */
public final class ConformanceClient {
    static final String METADATA = "https://conformance.invalid/metadata/";
    static final String TARGETS = "https://conformance.invalid/targets/";
    static final long MAX_TARGET_BYTES = 16L << 20;
    /** Longer than a call takes. A clock that is further behind the last call is the bridge's to refuse. */
    static final long MAX_WAIT_SECONDS = 30;

    private ConformanceClient() {}

    public static void main(String[] args) {
        int code;
        try {
            code = run(args);
        } catch (TufBridge.TufException e) {
            System.err.println("tuf-bridge-client: " + e.getMessage());
            code = 1;
        } catch (Exception e) {
            e.printStackTrace();
            code = 1;
        }
        System.exit(code);
    }

    static int run(String[] args) throws Exception {
        Path metadataDir = null;
        String metadataUrl = null;
        String targetBaseUrl = null;
        Path targetDir = null;
        List<String> targetNames = new ArrayList<>();
        List<String> positional = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--metadata-dir" -> metadataDir = Path.of(args[++i]);
                case "--metadata-url" -> metadataUrl = args[++i];
                case "--target-name" -> targetNames.add(args[++i]);
                case "--target-base-url" -> targetBaseUrl = args[++i];
                case "--target-dir" -> targetDir = Path.of(args[++i]);
                default -> positional.add(args[i]);
            }
        }
        if (metadataDir == null || positional.isEmpty()) {
            throw new IllegalArgumentException("usage: --metadata-dir DIR [options] init ROOT | refresh | download");
        }
        Path state = metadataDir.resolve(".bridge");
        Path shippedRoot = state.resolve("initial_root");
        Path datastore = state.resolve("datastore");
        switch (positional.get(0)) {
            case "init" -> {
                byte[] root = Files.readAllBytes(Path.of(positional.get(1)));
                Files.createDirectories(state);
                Files.write(shippedRoot, root);
                Files.write(metadataDir.resolve("root.json"), root);
                return 0;
            }
            case "refresh" -> {
                fetch(shippedRoot, datastore, metadataDir, metadataUrl, null, List.of());
                return 0;
            }
            case "download" -> {
                byte[][] targets = fetch(shippedRoot, datastore, metadataDir, metadataUrl, targetBaseUrl, targetNames);
                Files.createDirectories(targetDir);
                for (int i = 0; i < targets.length; i++) {
                    write(targetDir.resolve(fileName(targetNames.get(i))), targets[i]);
                }
                return 0;
            }
            default -> throw new IllegalArgumentException("unknown command " + positional.get(0));
        }
    }

    private static byte[][] fetch(Path shippedRoot, Path datastore, Path metadataDir, String metadataUrl,
            String targetBaseUrl, List<String> names) throws IOException, InterruptedException, TufBridge.TufException {
        System.load(System.getProperty("tuf.bridge.library"));
        awaitLastKnownTime(datastore);
        try {
            return TufBridge.refreshAndFetch(Files.readAllBytes(shippedRoot), datastore.toString(), METADATA,
                    TARGETS, names.toArray(new String[0]), MAX_TARGET_BYTES, fetcher(metadataUrl, targetBaseUrl));
        } finally {
            mirror(datastore, metadataDir);
        }
    }

    private static void awaitLastKnownTime(Path datastore) throws IOException, InterruptedException {
        Path stored = datastore.resolve("latest_known_time.json");
        if (!Files.exists(stored)) {
            return;
        }
        Instant last = Instant.parse(Files.readString(stored).strip().replace("\"", ""));
        if (last.isBefore(Instant.now().plusSeconds(MAX_WAIT_SECONDS))) {
            while (Instant.now().isBefore(last)) {
                Thread.sleep(10);
            }
        }
    }

    /** Maps the fixed https URLs onto the suite's server. 404 is "not found"; anything else but 200 fails. */
    static TufBridge.Fetcher fetcher(String metadataUrl, String targetBaseUrl) {
        return (url, maxBytes) -> {
            String real;
            if (metadataUrl != null && url.startsWith(METADATA)) {
                real = slash(metadataUrl) + url.substring(METADATA.length());
            } else if (targetBaseUrl != null && url.startsWith(TARGETS)) {
                real = slash(targetBaseUrl) + url.substring(TARGETS.length());
            } else {
                throw new IOException("unexpected URL " + url);
            }
            HttpURLConnection connection = (HttpURLConnection) URI.create(real).toURL().openConnection(Proxy.NO_PROXY);
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(10_000);
            connection.setReadTimeout(10_000);
            int status = connection.getResponseCode();
            if (status == HttpURLConnection.HTTP_NOT_FOUND) {
                return null;
            }
            if (status != HttpURLConnection.HTTP_OK) {
                throw new IOException("HTTP " + status + " for " + real);
            }
            try (InputStream in = connection.getInputStream()) {
                return in.readNBytes((int) Math.min(Integer.MAX_VALUE - 8, maxBytes + 1));
            }
        };
    }

    /** Copies the trusted role files from the datastore into the metadata directory and drops ones it no longer has. */
    static void mirror(Path datastore, Path metadataDir) throws IOException {
        Set<String> trusted = new HashSet<>();
        if (Files.isDirectory(datastore)) {
            try (DirectoryStream<Path> files = Files.newDirectoryStream(datastore, "*.json")) {
                for (Path file : files) {
                    String name = file.getFileName().toString();
                    if (!name.equals("latest_known_time.json")) {
                        write(metadataDir.resolve(name), Files.readAllBytes(file));
                        trusted.add(name);
                    }
                }
            }
        }
        try (DirectoryStream<Path> files = Files.newDirectoryStream(metadataDir, "*.json")) {
            for (Path file : files) {
                String name = file.getFileName().toString();
                // The root from init stays until the datastore holds one.
                boolean initialRoot = name.equals("root.json") && !trusted.contains(name);
                if (!trusted.contains(name) && !initialRoot) {
                    Files.delete(file);
                }
            }
        }
    }

    /** One flat file per target name; escaping '.' as well rules out ".", ".." and separators. */
    static String fileName(String targetName) {
        return URLEncoder.encode(targetName, StandardCharsets.UTF_8).replace(".", "%2E");
    }

    private static String slash(String url) {
        return url.endsWith("/") ? url : url + "/";
    }

    private static void write(Path file, byte[] bytes) throws IOException {
        Path partial = file.resolveSibling(file.getFileName() + ".partial");
        Files.write(partial, bytes);
        Files.move(partial, file, ATOMIC_MOVE, REPLACE_EXISTING);
    }
}
