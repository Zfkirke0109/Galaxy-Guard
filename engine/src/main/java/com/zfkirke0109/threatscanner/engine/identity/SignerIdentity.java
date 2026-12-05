package com.zfkirke0109.threatscanner.engine.identity;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Who signed an APK, or every APK of a package, as a signature verifier or the platform reported it.
 *
 * <p>Only a verified identity names signers. Its current signer set is every signer of the current contents: an APK
 * signed by several keys is identified by all of them together. A single signer that rotated its key keeps the
 * certificates it proved it used before, oldest first, as {@link #pastSigners}. That history is a separate,
 * historical relationship: it never makes an earlier certificate a current signer.
 */
public final class SignerIdentity {
    public enum Status {
        /** Every signature checked verifies; {@link #current} names the signers. */
        VERIFIED,
        /** The APK carries no signature. */
        UNSIGNED,
        /** A signature does not verify, or the file is not a well-formed signed APK. */
        INVALID,
        /** The APKs of one package are not all signed by the same signers. */
        INCONSISTENT,
    }

    private static final SignerIdentity UNSIGNED = new SignerIdentity(Status.UNSIGNED, null, List.of());
    private static final SignerIdentity INVALID = new SignerIdentity(Status.INVALID, null, List.of());
    private static final SignerIdentity INCONSISTENT = new SignerIdentity(Status.INCONSISTENT, null, List.of());

    public final Status status;
    /** Every signer of the current contents. Null unless {@link Status#VERIFIED}. */
    public final SignerSet current;
    /**
     * For a single signer that rotated its key: the digests of the certificates it used before the current one,
     * oldest first. Empty otherwise.
     */
    public final List<String> pastSigners;

    private SignerIdentity(Status status, SignerSet current, List<String> pastSigners) {
        this.status = status;
        this.current = current;
        this.pastSigners = pastSigners;
    }

    /**
     * A verified identity. {@code pastSigners} is the proven rotation history of a single signer, oldest first and
     * without the current certificate; a set of several signers has none.
     */
    public static SignerIdentity verified(SignerSet current, List<String> pastSigners) {
        Objects.requireNonNull(current, "current");
        List<String> past = List.copyOf(pastSigners);
        if (!past.isEmpty() && current.size() != 1) {
            throw new IllegalArgumentException("Only a single signer has a rotation history");
        }
        Set<String> seen = new HashSet<>(current.digests());
        for (String digest : past) {
            if (!seen.add(SignerSet.requireDigest(digest))) {
                throw new IllegalArgumentException("A rotation history names each certificate once, apart from the current one");
            }
        }
        return new SignerIdentity(Status.VERIFIED, current, past);
    }

    public static SignerIdentity unsigned() { return UNSIGNED; }

    public static SignerIdentity invalid() { return INVALID; }

    /**
     * The identity of a package from its base APK and every split. It is verified only when every APK is verified
     * with the same current signers, and it keeps the base's history. A broken signature in any APK makes the package
     * invalid; a package with no signature anywhere is unsigned; any other mix is inconsistent.
     */
    public static SignerIdentity ofPackage(SignerIdentity base, List<SignerIdentity> splits) {
        List<SignerIdentity> units = new ArrayList<>(splits.size() + 1);
        units.add(Objects.requireNonNull(base, "base"));
        for (SignerIdentity split : splits) units.add(Objects.requireNonNull(split, "split"));
        boolean allUnsigned = true;
        for (SignerIdentity unit : units) {
            if (unit.status == Status.INVALID) return INVALID;
            allUnsigned &= unit.status == Status.UNSIGNED;
        }
        if (allUnsigned) return UNSIGNED;
        for (SignerIdentity unit : units) {
            if (unit.status != Status.VERIFIED || !unit.current.equals(base.current)) return INCONSISTENT;
        }
        return base;
    }

    /** True only when this identity is verified and its current signers are exactly {@code expected}. */
    public boolean hasCurrentSigners(SignerSet expected) {
        return status == Status.VERIFIED && current.equals(expected);
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof SignerIdentity)) return false;
        SignerIdentity o = (SignerIdentity) other;
        return status == o.status && Objects.equals(current, o.current) && pastSigners.equals(o.pastSigners);
    }

    @Override public int hashCode() { return Objects.hash(status, current, pastSigners); }

    @Override public String toString() {
        return status == Status.VERIFIED ? status + " " + current + (pastSigners.isEmpty() ? "" : " after " + pastSigners) : status.name();
    }
}
