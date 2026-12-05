package com.zfkirke0109.threatscanner.engine.identity;

import java.util.Objects;

/**
 * A package name with the exact signer set that must sign it now, as an indicator or rule names it. The package
 * name of an APK is data the APK declares, so a name confirms nothing without the signers.
 */
public final class PackageIdentity {
    public final String packageName;
    public final SignerSet signers;

    public PackageIdentity(String packageName, SignerSet signers) {
        this.packageName = Objects.requireNonNull(packageName, "packageName");
        if (packageName.isEmpty()) throw new IllegalArgumentException("A package has a name");
        this.signers = Objects.requireNonNull(signers, "signers");
    }

    /**
     * True only when the observed package has exactly this name and a verified identity whose current signer set
     * equals this one. The same name with other signers, a certificate found only in the rotation history, and a
     * signer shared with a larger or smaller set never confirm. Unknown values confirm nothing.
     */
    public boolean isConfirmedBy(String observedPackage, SignerIdentity observed) {
        return packageName.equals(observedPackage) && observed != null && observed.hasCurrentSigners(signers);
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof PackageIdentity)) return false;
        PackageIdentity o = (PackageIdentity) other;
        return packageName.equals(o.packageName) && signers.equals(o.signers);
    }

    @Override public int hashCode() { return Objects.hash(packageName, signers); }

    @Override public String toString() { return packageName + " " + signers; }
}
