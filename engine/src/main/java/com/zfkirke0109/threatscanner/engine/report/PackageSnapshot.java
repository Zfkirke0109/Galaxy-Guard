package com.zfkirke0109.threatscanner.engine.report;

import com.zfkirke0109.threatscanner.engine.identity.SignerIdentity;
import com.zfkirke0109.threatscanner.engine.rules.ManifestSignal;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * What the platform reported for one installed package at one moment: its version, last update time, the path of its
 * base APK and of every split, its signers and, since issue 10.5, the permissions it requests and its manifest signals.
 * Two snapshots that differ in any field describe different installs. Paths are locations to read, never proof of
 * content; they stay on the device. Permission names are data, compared exactly.
 */
public final class PackageSnapshot {
    public final String packageName;
    public final long versionCode;
    public final long lastUpdateTime;
    public final String basePath;
    /** In the platform's order. */
    public final List<Split> splits;
    /**
     * The signers the platform verified when it installed the package, as it reports them now, or null when it reported
     * none. Issue 09.3.
     */
    public final SignerIdentity signers;
    /** The permissions the package requests, as the platform reports them; null when they were not read. Issue 10.5. */
    public final Set<String> permissions;
    /** The manifest signals of the package's components; null when they were not read. Issue 10.5. */
    public final Set<ManifestSignal> signals;

    /** A snapshot whose permissions and manifest signals were not read. */
    public PackageSnapshot(String packageName, long versionCode, long lastUpdateTime, String basePath, List<Split> splits,
                           SignerIdentity signers) {
        this(packageName, versionCode, lastUpdateTime, basePath, splits, signers, null, null);
    }

    /** A snapshot with the permissions and the manifest signals the platform reported, both or neither: a manifest is read whole. */
    public PackageSnapshot(String packageName, long versionCode, long lastUpdateTime, String basePath, List<Split> splits,
                           SignerIdentity signers, Set<String> permissions, Set<ManifestSignal> signals) {
        this.packageName = Objects.requireNonNull(packageName, "packageName");
        if (packageName.isEmpty()) throw new IllegalArgumentException("A package has a name");
        this.versionCode = versionCode;
        this.lastUpdateTime = lastUpdateTime;
        this.basePath = Objects.requireNonNull(basePath, "basePath");
        this.splits = List.copyOf(splits);
        this.signers = signers;
        if ((permissions == null) != (signals == null)) {
            throw new IllegalArgumentException("A manifest's permissions and signals are read together");
        }
        this.permissions = permissions == null ? null : Set.copyOf(permissions);
        this.signals = signals == null ? null : Set.copyOf(signals);
        Set<String> names = new HashSet<>();
        Set<String> paths = new HashSet<>();
        paths.add(basePath);
        for (Split split : this.splits) {
            if (!names.add(split.name)) throw new IllegalArgumentException("Split " + split.name + " is listed twice");
            // One file is one unit: the same file under two names would count its evidence twice.
            if (!paths.add(split.path)) throw new IllegalArgumentException("Split " + split.name + " repeats a path");
        }
    }

    /** One split APK of an installed package. */
    public static final class Split {
        public final String name;
        public final String path;

        public Split(String name, String path) {
            this.name = Objects.requireNonNull(name, "name");
            this.path = Objects.requireNonNull(path, "path");
        }

        @Override public boolean equals(Object other) {
            if (!(other instanceof Split)) return false;
            Split o = (Split) other;
            return name.equals(o.name) && path.equals(o.path);
        }

        @Override public int hashCode() { return Objects.hash(name, path); }

        @Override public String toString() { return name + "=" + path; }
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof PackageSnapshot)) return false;
        PackageSnapshot o = (PackageSnapshot) other;
        return packageName.equals(o.packageName) && versionCode == o.versionCode && lastUpdateTime == o.lastUpdateTime
            && basePath.equals(o.basePath) && splits.equals(o.splits) && Objects.equals(signers, o.signers)
            && Objects.equals(permissions, o.permissions) && Objects.equals(signals, o.signals);
    }

    @Override public int hashCode() {
        return Objects.hash(packageName, versionCode, lastUpdateTime, basePath, splits, signers, permissions, signals);
    }

    @Override public String toString() {
        return packageName + " v" + versionCode + " @" + lastUpdateTime + " [" + basePath + ", " + splits + "] " + signers
            + (permissions == null ? "" : " permissions=" + new TreeSet<>(permissions) + " signals=" + new TreeSet<>(signals));
    }
}
