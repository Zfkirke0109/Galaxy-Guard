package com.zfkirke0109.threatscanner.engine.identity;

import static com.zfkirke0109.threatscanner.engine.Check.equal;
import static com.zfkirke0109.threatscanner.engine.Check.fails;
import static com.zfkirke0109.threatscanner.engine.Check.that;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Issue 09.1: a signer set is the sorted, unique SHA-256 digests of the DER-encoded certificates that sign an APK,
 * in the versioned encoding ats-signerset-v1. The golden digests were computed independently with Python's hashlib.
 * The certificate bytes are synthetic: the set hashes the encoding it is given and never parses it.
 */
public final class SignerSetTest {
    private static final String ZEROS = "0".repeat(64);
    private static final String FIVES = "5".repeat(64);
    private static final String EFFS = "f".repeat(64);
    private static final String CERT_A = "ddd44cf34042395a5b4cab4e16c84944cde92c1b504e6ff5d90854cedb38fa90";
    private static final String CERT_B = "9c60f4e0ffa1c7d5ea2576640072ae96944f72ad64eed1b49dd4297d7cf205f9";

    private static byte[] der(String text) { return text.getBytes(StandardCharsets.US_ASCII); }

    public static void testTheEncodingIsVersionedSortedAndUnique() {
        SignerSet set = SignerSet.ofDigests(Arrays.asList(EFFS, ZEROS, EFFS));
        equal(List.of(ZEROS, EFFS), set.digests(), "digests are sorted and unique");
        equal(2, set.size(), "a repeated signer counts once");
        equal("ats-signerset-v1\n" + ZEROS + "\n" + EFFS + "\n", set.canonical(), "the canonical form");
        equal("dc9f250bd9d26099917231dcca87e8e95e9c6ca0509b82b29fd28511199271fc", set.digest(),
            "the set digest is SHA-256 of the canonical ASCII bytes");
        equal("27e4ebe5695699d5eb3a81d2bb62b48aab17ba41cc750944d33bb5fa4a5227f5",
            SignerSet.ofDigests(List.of(FIVES)).digest(), "a single signer has a set digest of its own");
        that(!set.digest().equals(EFFS) && !set.digest().equals(ZEROS), "a set digest is never a certificate digest");
    }

    public static void testCertificatesAreIdentifiedBySha256OfTheirDerBytes() {
        SignerSet one = SignerSet.ofCertificates(List.of(der("synthetic DER certificate A")));
        equal(List.of(CERT_A), one.digests(), "a certificate is its SHA-256 digest");
        SignerSet two = SignerSet.ofCertificates(
            List.of(der("synthetic DER certificate A"), der("synthetic DER certificate B"), der("synthetic DER certificate A")));
        equal(List.of(CERT_B, CERT_A), two.digests(), "certificates are sorted by digest, and a repeat counts once");
        equal("9cecd4fd1c67848e1ba22421827e30842b7b1ff64a40d8ed1d525188fa135377", two.digest(), "the golden set digest");
        equal(SignerSet.ofDigests(List.of(CERT_A, CERT_B)), two, "certificates and their digests make the same set");
    }

    public static void testOrderDoesNotChangeASet() {
        SignerSet forward = SignerSet.ofDigests(List.of(ZEROS, FIVES));
        SignerSet backward = SignerSet.ofDigests(List.of(FIVES, ZEROS));
        equal(forward, backward, "the same signers in another order are the same set");
        equal(forward.hashCode(), backward.hashCode(), "equal sets hash alike");
        equal(forward.digest(), backward.digest(), "equal sets have one digest");
        that(!forward.equals(SignerSet.ofDigests(List.of(ZEROS))), "a subset is another set");
        that(!forward.equals(SignerSet.ofDigests(List.of(ZEROS, FIVES, EFFS))), "a superset is another set");
    }

    public static void testAnEmptyOrMalformedSetIsRejected() throws Exception {
        fails(IllegalArgumentException.class, () -> SignerSet.ofDigests(Collections.emptyList()));
        fails(IllegalArgumentException.class, () -> SignerSet.ofCertificates(Collections.emptyList()));
        fails(IllegalArgumentException.class, () -> SignerSet.ofCertificates(List.of(new byte[0])));
        fails(IllegalArgumentException.class, () -> SignerSet.ofDigests(List.of("F".repeat(64))));
        fails(IllegalArgumentException.class, () -> SignerSet.ofDigests(List.of("0".repeat(63))));
        fails(IllegalArgumentException.class, () -> SignerSet.ofDigests(List.of("0".repeat(65))));
        fails(IllegalArgumentException.class, () -> SignerSet.ofDigests(List.of("g".repeat(64))));
        fails(IllegalArgumentException.class, () -> SignerSet.ofDigests(List.of("ab:".repeat(21) + "a")));
        fails(NullPointerException.class, () -> SignerSet.ofDigests(Arrays.asList(ZEROS, null)));
        fails(NullPointerException.class, () -> SignerSet.ofCertificates(Arrays.asList(der("x"), null)));
    }

    public static void testOnlyTheExactCanonicalFormParses() throws Exception {
        SignerSet set = SignerSet.ofDigests(List.of(ZEROS, EFFS));
        equal(set, SignerSet.parse(set.canonical()), "the canonical form parses back to its set");
        String header = "ats-signerset-v1\n";
        for (String text : List.of(
                "",
                header,
                ZEROS + "\n",
                "ats-signerset-v2\n" + ZEROS + "\n",
                "ats-signerset-v1 \n" + ZEROS + "\n",
                header + ZEROS,
                header + ZEROS + "\n\n",
                header + "\n" + ZEROS + "\n",
                header + ZEROS + "\r\n",
                "ats-signerset-v1\r\n" + ZEROS + "\n",
                header + EFFS + "\n" + ZEROS + "\n",
                header + ZEROS + "\n" + ZEROS + "\n",
                header + "F".repeat(64) + "\n",
                header + ZEROS + " \n",
                header + ZEROS + "\n" + "trailing")) {
            fails(IllegalArgumentException.class, () -> SignerSet.parse(text));
        }
        fails(NullPointerException.class, () -> SignerSet.parse(null));
    }

    public static void testTheDigestListCannotBeChanged() throws Exception {
        SignerSet set = SignerSet.ofDigests(List.of(ZEROS));
        fails(UnsupportedOperationException.class, () -> set.digests().add(EFFS));
        equal(1, set.size(), "the set is unchanged");
    }
}
