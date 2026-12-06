package com.zfkirke0109.threatscanner.engine.rules;

import com.zfkirke0109.threatscanner.engine.policy.Subject;
import java.util.Objects;
import java.util.Set;

/**
 * What a scan established about one subject, for rules to match: the subject itself (a file's digest and, for an APK
 * whose signature verified, its release) and, when the scan read them, the permissions it declares and its manifest
 * signals. Whatever was not read matches nothing.
 */
public final class Facts {
    public final Subject subject;
    /** The declared permissions; null when the scan did not read them. */
    public final Set<String> permissions;
    /** The manifest signals; null when the scan did not read them. */
    public final Set<ManifestSignal> signals;

    private Facts(Subject subject, Set<String> permissions, Set<ManifestSignal> signals) {
        this.subject = Objects.requireNonNull(subject, "subject");
        this.permissions = permissions == null ? null : Set.copyOf(permissions);
        this.signals = signals == null ? null : Set.copyOf(signals);
    }

    /** A subject whose permissions and manifest were not read. */
    public static Facts of(Subject subject) { return new Facts(subject, null, null); }

    /** A subject whose permissions and manifest signals were read: these are all of them. */
    public static Facts of(Subject subject, Set<String> permissions, Set<ManifestSignal> signals) {
        return new Facts(subject, Objects.requireNonNull(permissions, "permissions"), Objects.requireNonNull(signals, "signals"));
    }
}
