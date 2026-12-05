package com.zfkirke0109.threatscanner.update;

import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;

/**
 * The tough TUF client behind one JNI call (issue 03 spike). Nothing here is used by the app until the update
 * path is enabled (issue 06). Callers load the native library first: {@code System.loadLibrary("tuf_bridge")}
 * on Android, {@code System.load(path)} in host tests.
 */
public final class TufBridge {
    private TufBridge() {}

    /** Supplies repository bytes. The native library never opens a network connection itself. */
    @FunctionalInterface
    public interface Fetcher {
        /**
         * Returns the document at {@code url}, or {@code null} when it does not exist (HTTP 404). Returning more
         * than {@code maxBytes} bytes fails the refresh, so implementations stop reading at {@code maxBytes + 1}.
         * Any exception fails the refresh as a {@code transport} failure.
         */
        byte[] fetch(String url, long maxBytes) throws IOException;
    }

    /** A refresh or target that did not verify. Nothing from a failed call may be used. */
    public static final class TufException extends Exception {
        private static final long serialVersionUID = 1L;
        private final String kind;

        public TufException(String kind, String detail) {
            super(kind + ": " + detail);
            this.kind = kind;
        }

        /**
         * One of {@code invalid_argument}, {@code not_listed}, {@code too_large}, {@code transport},
         * {@code rejected} (TUF verification failed), {@code expired} (trusted metadata has expired: a freeze,
         * or a repository that stopped re-signing), {@code clock} (the device clock reads earlier than a time this
         * datastore has already seen) or {@code internal}.
         */
        public String kind() {
            return kind;
        }
    }

    /**
     * Refreshes trusted metadata from {@code metadataBaseUrl}, keeping it under {@code datastoreDir}, then
     * returns the verified bytes of each of {@code targetNames}, in order, all checked against that one refresh.
     * An empty list only refreshes. Every name must be listed (directly or through a delegation) and within
     * {@code maxTargetBytes} before any target is downloaded; the first failure fails the whole call.
     * {@code shippedRoot} is the root.json bundled with the app; a newer root verified earlier and kept in the
     * datastore takes its place. Base URLs must be https.
     */
    public static native byte[][] refreshAndFetch(byte[] shippedRoot, String datastoreDir, String metadataBaseUrl,
            String targetsBaseUrl, String[] targetNames, long maxTargetBytes, Fetcher fetcher) throws TufException;

    /**
     * The expiry of each top-level role trusted in {@code datastoreDir}, as RFC 3339 text in the order root,
     * timestamp, snapshot, targets. An entry is null while that role is not trusted. Reads only the datastore.
     */
    public static native String[] trustedExpiry(String datastoreDir) throws TufException;

    /**
     * When the metadata trusted in {@code datastoreDir} stops verifying: the earliest expiry of the four top-level
     * roles, or null until all four are trusted. After a failed refresh it still describes what was last accepted.
     */
    public static Instant trustedUntil(String datastoreDir) throws TufException {
        Instant earliest = null;
        for (String text : trustedExpiry(datastoreDir)) {
            if (text == null) {
                return null;
            }
            Instant expires;
            try {
                expires = Instant.parse(text);
            } catch (DateTimeParseException e) {
                throw new TufException("internal", "unreadable expiry " + text);
            }
            if (earliest == null || expires.isBefore(earliest)) {
                earliest = expires;
            }
        }
        return earliest;
    }
}
