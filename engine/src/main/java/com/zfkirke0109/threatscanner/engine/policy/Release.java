package com.zfkirke0109.threatscanner.engine.policy;

import com.zfkirke0109.threatscanner.engine.identity.PackageNames;
import com.zfkirke0109.threatscanner.engine.identity.SignerSet;
import java.util.Objects;

/**
 * A verified release: the package name an APK declares, its exact current signers and its version code. Build one only
 * from an APK whose signature verified (issue 09); the name alone proves nothing.
 */
public final class Release {
    public final String packageName;
    public final SignerSet signers;
    public final long versionCode;

    public Release(String packageName, SignerSet signers, long versionCode) {
        if (!PackageNames.isValid(packageName)) throw new IllegalArgumentException("Not a package name Android accepts");
        this.packageName = packageName;
        this.signers = Objects.requireNonNull(signers, "signers");
        this.versionCode = versionCode;
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof Release)) return false;
        Release o = (Release) other;
        return packageName.equals(o.packageName) && signers.equals(o.signers) && versionCode == o.versionCode;
    }

    @Override public int hashCode() { return Objects.hash(packageName, signers, versionCode); }

    @Override public String toString() { return packageName + " v" + versionCode + " " + signers; }
}
