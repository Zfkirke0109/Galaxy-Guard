package com.zfkirke0109.threatscanner.engine.identity;

import static com.zfkirke0109.threatscanner.engine.Check.equal;
import static com.zfkirke0109.threatscanner.engine.Check.fails;
import static com.zfkirke0109.threatscanner.engine.Check.that;

import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity.Status;
import java.util.Collections;
import java.util.List;

/**
 * Issue 09.1: the identity decision. A package identity is confirmed only by a verified signature whose current
 * signer set equals the expected set exactly, on a package of the same name. A name alone, a certificate that
 * appears only in the rotation history, and a signer shared with a larger or smaller set never confirm. The
 * digests are synthetic.
 */
public final class PackageIdentityTest {
    private static final String PACKAGE = "org.example.harmless";
    private static final String A = "a".repeat(64);
    private static final String B = "b".repeat(64);
    private static final String C = "c".repeat(64);

    private static SignerSet set(String... digests) { return SignerSet.ofDigests(List.of(digests)); }

    private static SignerIdentity signedBy(String... digests) {
        return SignerIdentity.verified(set(digests), Collections.emptyList());
    }

    private static PackageIdentity expected(String... digests) { return new PackageIdentity(PACKAGE, set(digests)); }

    public static void testTheExactCurrentSignersOfTheSamePackageConfirm() {
        that(expected(A).isConfirmedBy(PACKAGE, signedBy(A)), "the same package signed by exactly A confirms (A)");
        that(expected(A, B).isConfirmedBy(PACKAGE, signedBy(B, A)), "both signers, in any order, confirm (A, B)");
    }

    public static void testANameAloneNeverConfirms() {
        that(!expected(A).isConfirmedBy(PACKAGE, signedBy(C)), "the same name signed by another key");
        that(!expected(A).isConfirmedBy(PACKAGE, SignerIdentity.unsigned()), "the same name without a signature");
        that(!expected(A).isConfirmedBy(PACKAGE, SignerIdentity.invalid()), "the same name with a broken signature");
        that(!expected(A).isConfirmedBy("org.example.harmless.copy", signedBy(A)), "the same key on a similar name");
        that(!expected(A).isConfirmedBy("org.example.harmles", signedBy(A)), "the same key on a shorter name");
        that(!expected(A).isConfirmedBy("ORG.EXAMPLE.HARMLESS", signedBy(A)), "names compare exactly");
    }

    public static void testAnOldCertificateAloneNeverConfirms() {
        SignerIdentity rotated = SignerIdentity.verified(set(B), List.of(A));
        equal(set(B), rotated.current, "the newest signer is the current one");
        equal(List.of(A), rotated.pastSigners, "the earlier signer stays in the history");
        that(!expected(A).isConfirmedBy(PACKAGE, rotated), "a certificate found only in the history");
        that(expected(B).isConfirmedBy(PACKAGE, rotated), "the current signer of a rotated package");
        that(!expected(A, B).isConfirmedBy(PACKAGE, rotated), "history and current signer together are not a signer set");
    }

    public static void testASharedSignerAloneNeverConfirms() {
        SignerIdentity both = signedBy(A, B);
        that(!expected(A).isConfirmedBy(PACKAGE, both), "one of two signers");
        that(!expected(B).isConfirmedBy(PACKAGE, both), "the other of two signers");
        that(!expected(A, B, C).isConfirmedBy(PACKAGE, both), "two of three expected signers");
        that(!expected(A, B).isConfirmedBy(PACKAGE, signedBy(A)), "one of two expected signers");
    }

    public static void testHistoryBelongsToASingleSigner() throws Exception {
        fails(IllegalArgumentException.class, () -> SignerIdentity.verified(set(A, B), List.of(C)));
        fails(IllegalArgumentException.class, () -> SignerIdentity.verified(set(A), List.of(A)));
        fails(IllegalArgumentException.class, () -> SignerIdentity.verified(set(B), List.of(A, A)));
        fails(IllegalArgumentException.class, () -> SignerIdentity.verified(set(B), List.of("A".repeat(64))));
        fails(NullPointerException.class, () -> SignerIdentity.verified(null, Collections.emptyList()));
        SignerIdentity twice = SignerIdentity.verified(set(C), List.of(A, B));
        equal(List.of(A, B), twice.pastSigners, "the history keeps its order, oldest first");
        fails(UnsupportedOperationException.class, () -> twice.pastSigners.add(C));
    }

    public static void testOnlyAVerifiedIdentityHasSigners() {
        equal(Status.VERIFIED, signedBy(A).status, "a verified signature");
        for (SignerIdentity none : List.of(SignerIdentity.unsigned(), SignerIdentity.invalid())) {
            equal(null, none.current, none.status + " has no current signers");
            equal(List.of(), none.pastSigners, none.status + " has no history");
        }
        equal(Status.UNSIGNED, SignerIdentity.unsigned().status, "no signature");
        equal(Status.INVALID, SignerIdentity.invalid().status, "a signature that does not verify");
    }

    public static void testEveryUnitOfAPackageMustHaveTheSameSigners() {
        SignerIdentity same = SignerIdentity.ofPackage(signedBy(A), List.of(signedBy(A), signedBy(A)));
        equal(signedBy(A), same, "a base and splits signed alike are one verified identity");
        equal(signedBy(A), SignerIdentity.ofPackage(signedBy(A), List.of()), "a package without splits is its base");
        SignerIdentity rotated = SignerIdentity.verified(set(B), List.of(A));
        equal(rotated, SignerIdentity.ofPackage(rotated, List.of(signedBy(B))), "the package keeps the base's history");

        SignerIdentity mismatched = SignerIdentity.ofPackage(signedBy(A), List.of(signedBy(B)));
        equal(Status.INCONSISTENT, mismatched.status, "a split signed by another key");
        equal(null, mismatched.current, "an inconsistent package has no current signers");
        that(!expected(A).isConfirmedBy(PACKAGE, mismatched), "the base's signer alone");
        that(!expected(B).isConfirmedBy(PACKAGE, mismatched), "the split's signer alone");
        that(!expected(A, B).isConfirmedBy(PACKAGE, mismatched), "the signers of different units together");

        equal(Status.INCONSISTENT, SignerIdentity.ofPackage(signedBy(A), List.of(signedBy(A, B))).status,
            "a split with an extra signer");
        equal(Status.INCONSISTENT, SignerIdentity.ofPackage(signedBy(A), List.of(SignerIdentity.unsigned())).status,
            "an unsigned split");
        equal(Status.INVALID, SignerIdentity.ofPackage(signedBy(A), List.of(signedBy(B), SignerIdentity.invalid())).status,
            "a broken signature anywhere makes the package invalid");
        equal(Status.INVALID, SignerIdentity.ofPackage(SignerIdentity.invalid(), List.of(signedBy(A))).status,
            "a broken base");
        equal(Status.UNSIGNED, SignerIdentity.ofPackage(SignerIdentity.unsigned(), List.of(SignerIdentity.unsigned())).status,
            "a package with no signature at all");
    }

    public static void testAnExpectedIdentityNamesAPackage() throws Exception {
        fails(IllegalArgumentException.class, () -> new PackageIdentity("", set(A)));
        fails(NullPointerException.class, () -> new PackageIdentity(null, set(A)));
        fails(NullPointerException.class, () -> new PackageIdentity(PACKAGE, null));
        that(!expected(A).isConfirmedBy(null, signedBy(A)), "an unknown name confirms nothing");
        that(!expected(A).isConfirmedBy(PACKAGE, null), "an unknown identity confirms nothing");
    }
}
