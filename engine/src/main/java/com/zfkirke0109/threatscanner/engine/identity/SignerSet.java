package com.zfkirke0109.threatscanner.engine.identity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.TreeSet;

/**
 * The certificates that sign an APK, each named by the SHA-256 digest of its DER encoding. A set is never empty,
 * and its digests are sorted and unique, so the same signers always give the same set.
 *
 * <p>The canonical form, encoding {@value #ENCODING}, is ASCII: the line {@code ats-signerset-v1}, then one line
 * per digest in lowercase hex, in ascending order, each line ending in LF. Every line but the first has a fixed
 * length and the set is sorted, so no two sets share a canonical form. The set digest is SHA-256 of those bytes.
 * The evidence store indexes package identities by package name and set digest.
 */
public final class SignerSet {
    public static final String ENCODING = "ats-signerset-v1";
    private static final String HEADER = ENCODING + "\n";
    private static final int DIGEST_LENGTH = 64;
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private final List<String> digests;

    private SignerSet(TreeSet<String> sorted) {
        if (sorted.isEmpty()) throw new IllegalArgumentException("A signer set has at least one signer");
        this.digests = List.copyOf(sorted);
    }

    /**
     * The set of these certificates. Each is hashed as given, so pass the DER encoding the platform or the verifier
     * reports, such as {@code Signature.toByteArray()} or {@code X509Certificate.getEncoded()}. The bytes are not
     * parsed here.
     */
    public static SignerSet ofCertificates(Collection<byte[]> derCertificates) {
        TreeSet<String> sorted = new TreeSet<>();
        for (byte[] der : derCertificates) {
            Objects.requireNonNull(der, "certificate");
            if (der.length == 0) throw new IllegalArgumentException("A certificate has an encoding");
            sorted.add(sha256(der));
        }
        return new SignerSet(sorted);
    }

    /** The set of these certificate digests, each 64 lowercase hex characters. */
    public static SignerSet ofDigests(Collection<String> digests) {
        TreeSet<String> sorted = new TreeSet<>();
        for (String digest : digests) sorted.add(requireDigest(digest));
        return new SignerSet(sorted);
    }

    /** Reads a canonical form, and nothing else: another version, order, case or line ending is rejected. */
    public static SignerSet parse(String canonical) {
        Objects.requireNonNull(canonical, "canonical");
        if (!canonical.startsWith(HEADER)) throw new IllegalArgumentException("Not an " + ENCODING + " signer set");
        String body = canonical.substring(HEADER.length());
        if (body.isEmpty() || body.length() % (DIGEST_LENGTH + 1) != 0) {
            throw new IllegalArgumentException("A signer set has whole lines of one digest each");
        }
        TreeSet<String> sorted = new TreeSet<>();
        String previous = null;
        for (int start = 0; start < body.length(); start += DIGEST_LENGTH + 1) {
            if (body.charAt(start + DIGEST_LENGTH) != '\n') throw new IllegalArgumentException("Each digest ends its line");
            String digest = requireDigest(body.substring(start, start + DIGEST_LENGTH));
            if (previous != null && previous.compareTo(digest) >= 0) {
                throw new IllegalArgumentException("Digests are sorted and unique");
            }
            sorted.add(digest);
            previous = digest;
        }
        return new SignerSet(sorted);
    }

    static String requireDigest(String digest) {
        Objects.requireNonNull(digest, "digest");
        if (digest.length() != DIGEST_LENGTH) throw new IllegalArgumentException("A certificate digest has 64 hex characters");
        for (int i = 0; i < DIGEST_LENGTH; i++) {
            char c = digest.charAt(i);
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) {
                throw new IllegalArgumentException("A certificate digest is lowercase hex");
            }
        }
        return digest;
    }

    /** The certificate digests in ascending order. */
    public List<String> digests() { return digests; }

    public int size() { return digests.size(); }

    public String canonical() {
        StringBuilder text = new StringBuilder(HEADER.length() + digests.size() * (DIGEST_LENGTH + 1)).append(HEADER);
        for (String digest : digests) text.append(digest).append('\n');
        return text.toString();
    }

    /**
     * SHA-256 of the canonical form: the key of this set. The canonical form starts with the encoding line, not with
     * a certificate, so a set digest never stands for a certificate digest, even for a set of one.
     */
    public String digest() { return sha256(canonical().getBytes(StandardCharsets.US_ASCII)); }

    private static String sha256(byte[] data) {
        byte[] hash;
        try {
            hash = MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException ex) {
            throw new AssertionError(ex);
        }
        char[] encoded = new char[hash.length * 2];
        for (int i = 0; i < hash.length; i++) {
            encoded[2 * i] = HEX[(hash[i] & 0xff) >>> 4];
            encoded[2 * i + 1] = HEX[hash[i] & 15];
        }
        return new String(encoded);
    }

    @Override public boolean equals(Object other) {
        return other instanceof SignerSet && digests.equals(((SignerSet) other).digests);
    }

    @Override public int hashCode() { return digests.hashCode(); }

    @Override public String toString() { return "SignerSet" + digests; }
}
