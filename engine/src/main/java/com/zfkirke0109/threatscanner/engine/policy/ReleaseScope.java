package com.zfkirke0109.threatscanner.engine.policy;

import com.zfkirke0109.threatscanner.engine.identity.PackageNames;
import com.zfkirke0109.threatscanner.engine.identity.SignerSet;
import java.util.Objects;

/**
 * A range of releases: one package, exactly one current signer set, and an inclusive version-code range whose ends may
 * be open. The same name with other signers, or a subset or superset of the signers, is another publisher's app.
 */
public final class ReleaseScope {
    public final String packageName;
    public final SignerSet signers;
    /** Lowest version code included, or null for no lower bound. */
    public final Long minVersion;
    /** Highest version code included, or null for no upper bound. */
    public final Long maxVersion;

    public ReleaseScope(String packageName, SignerSet signers, Long minVersion, Long maxVersion) {
        if (!PackageNames.isValid(packageName)) throw new IllegalArgumentException("Not a package name Android accepts");
        this.packageName = packageName;
        this.signers = Objects.requireNonNull(signers, "signers");
        if (minVersion != null && maxVersion != null && minVersion > maxVersion) {
            throw new IllegalArgumentException("An empty version range");
        }
        this.minVersion = minVersion;
        this.maxVersion = maxVersion;
    }

    /** Whether the verified release is in this range. A subject without a verified release is in none. */
    public boolean matches(Release release) {
        return release != null && packageName.equals(release.packageName) && signers.equals(release.signers)
            && (minVersion == null || release.versionCode >= minVersion)
            && (maxVersion == null || release.versionCode <= maxVersion);
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof ReleaseScope)) return false;
        ReleaseScope o = (ReleaseScope) other;
        return packageName.equals(o.packageName) && signers.equals(o.signers) && Objects.equals(minVersion, o.minVersion)
            && Objects.equals(maxVersion, o.maxVersion);
    }

    @Override public int hashCode() { return Objects.hash(packageName, signers, minVersion, maxVersion); }

    @Override public String toString() {
        return packageName + " [" + (minVersion == null ? "" : minVersion) + ".." + (maxVersion == null ? "" : maxVersion)
            + "] " + signers;
    }
}
