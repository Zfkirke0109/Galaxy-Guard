package com.zfkirke0109.threatscanner.engine.report;

import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * What the platform reported for one installed package at one moment: its version, last update time and the path of
 * its base APK and of every split. Two snapshots that differ in any field describe different installs. Paths are
 * locations to read, never proof of content; they stay on the device.
 */
public final class PackageSnapshot {
    public final String packageName;
    public final long versionCode;
    public final long lastUpdateTime;
    public final String basePath;
    /** In the platform's order. */
    public final List<Split> splits;

    public PackageSnapshot(String packageName, long versionCode, long lastUpdateTime, String basePath, List<Split> splits) {
        this.packageName = Objects.requireNonNull(packageName, "packageName");
        if (packageName.isEmpty()) throw new IllegalArgumentException("A package has a name");
        this.versionCode = versionCode;
        this.lastUpdateTime = lastUpdateTime;
        this.basePath = Objects.requireNonNull(basePath, "basePath");
        this.splits = List.copyOf(splits);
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
            && basePath.equals(o.basePath) && splits.equals(o.splits);
    }

    @Override public int hashCode() { return Objects.hash(packageName, versionCode, lastUpdateTime, basePath, splits); }

    @Override public String toString() {
        return packageName + " v" + versionCode + " @" + lastUpdateTime + " [" + basePath + ", " + splits + "]";
    }
}
