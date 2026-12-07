package com.zfkirke0109.threatscanner.engine.rules;

import com.zfkirke0109.threatscanner.engine.identity.PackageNames;
import com.zfkirke0109.threatscanner.engine.identity.SignerSet;
import com.zfkirke0109.threatscanner.engine.policy.Category;
import com.zfkirke0109.threatscanner.engine.policy.Ids;
import com.zfkirke0109.threatscanner.engine.policy.Kind;
import com.zfkirke0109.threatscanner.engine.policy.Observation;
import com.zfkirke0109.threatscanner.engine.policy.Release;
import com.zfkirke0109.threatscanner.engine.policy.ReleaseScope;
import com.zfkirke0109.threatscanner.engine.policy.Review;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * One rule of an {@code ats-rules-v1} set: data that the interpreter reads, never code. Each kind has fixed
 * predicates, compared exactly: an exact file its SHA-256; a release its package, exact current signer certificates
 * and an optional version-code range; a signer one certificate in the current set; and the weak kinds a package name,
 * a declared permission or a manifest signal. A rule names no verdict: the evidence table derives it.
 */
public final class Rule {
    public static final Pattern ID = Pattern.compile("[a-z0-9][a-z0-9._-]{0,95}");
    public static final int MAX_VERSION = 999_999;
    public static final int MAX_EXPLANATION = Ids.MAX_EXPLANATION;
    public static final int MAX_SIGNERS = 16;

    /** In the format's order: with several fields missing, the first is named. */
    private static final List<String> FIELDS =
        List.of("id", "version", "kind", "category", "explanation", "source", "group", "match");
    private static final List<String> OPTIONAL = List.of("review", "expires");
    private static final List<String> REVIEW = List.of("reviewer", "group", "date", "promotes");

    public final String id;
    public final int version;
    public final Kind kind;
    public final Category category;
    /** Plain text for the person reading a finding; data, shown as written. */
    public final String explanation;
    public final String source;
    public final String group;
    /** Null when no reviewer reviewed the rule. */
    public final Review review;
    /** The first day, UTC, on which the rule matches nothing; null when it does not expire. */
    public final String expires;
    private final Long expiresAt;
    /** The predicates by their field names, for the summary. */
    private final Map<String, String> predicates;
    private final String sha256;
    private final ReleaseScope scope;
    private final String certificate;
    private final String packageName;
    private final String permission;
    private final ManifestSignal signal;
    private final Observation observation;

    private Rule(Fields f) throws RuleFormatException {
        f.only(FIELDS, OPTIONAL);
        id = f.matching("id", ID, "a rule ID: lowercase ASCII letters, digits, '.', '_' and '-', at most 96");
        version = (int) f.integer("version", 1, MAX_VERSION);
        try {
            kind = Kind.of(f.string("kind"));
        } catch (IllegalArgumentException ex) {
            throw f.error("kind", "not a kind this format has");
        }
        try {
            category = Category.of(f.string("category"));
        } catch (IllegalArgumentException ex) {
            throw f.error("category", "not a category this format has");
        }
        if (category == Category.TEST_MARKER) throw f.error("category", "the test marker is the project's own, not a rule");
        if (category == Category.KNOWN_GOOD && kind != Kind.RELEASE) throw f.error("category", "only a release can be known good");
        explanation = f.text("explanation", MAX_EXPLANATION);
        source = f.name("source");
        group = f.name("group");
        review = f.has("review") ? review(f.object("review")) : null;
        expires = f.has("expires") ? f.date("expires") : null;
        expiresAt = expires == null ? null : Fields.startOfDay(expires);

        Fields m = f.object("match");
        predicates = new TreeMap<>();
        String sha = null;
        ReleaseScope releaseScope = null;
        String cert = null;
        String name = null;
        String perm = null;
        ManifestSignal sig = null;
        switch (kind) {
            case EXACT_FILE:
                m.only(List.of("sha256"), List.of());
                sha = put("sha256", m.sha256("sha256"));
                break;
            case RELEASE:
                m.only(List.of("package", "signers"), List.of("min_version", "max_version"));
                String releasePackage = put("package", packageName(m, "package"));
                List<String> signers = signers(m);
                predicates.put("signers", String.join(",", signers));
                Long min = m.has("min_version") ? m.integer("min_version", 0, Long.MAX_VALUE) : null;
                Long max = m.has("max_version") ? m.integer("max_version", 0, Long.MAX_VALUE) : null;
                if (min != null && max != null && min > max) throw m.error("max_version", "below min_version");
                if (min != null) predicates.put("min_version", Long.toString(min));
                if (max != null) predicates.put("max_version", Long.toString(max));
                releaseScope = new ReleaseScope(releasePackage, SignerSet.ofDigests(signers), min, max);
                break;
            case SIGNER:
                m.only(List.of("certificate"), List.of());
                cert = put("certificate", m.sha256("certificate"));
                break;
            case PACKAGE_NAME:
                m.only(List.of("package"), List.of());
                name = put("package", packageName(m, "package"));
                break;
            case PERMISSION:
                m.only(List.of("permission"), List.of());
                perm = put("permission", packageName(m, "permission"));
                break;
            case MANIFEST:
                m.only(List.of("signal"), List.of());
                try {
                    sig = ManifestSignal.of(m.string("signal"));
                } catch (IllegalArgumentException ex) {
                    throw m.error("signal", "not a manifest signal this format has");
                }
                predicates.put("signal", sig.wire);
                break;
            default:
                throw new AssertionError(kind);
        }
        sha256 = sha;
        scope = releaseScope;
        certificate = cert;
        packageName = name;
        permission = perm;
        signal = sig;
        observation = new Observation(kind, category, source, id + ":v" + version, group, review, explanation);
    }

    static Rule read(Fields fields) throws RuleFormatException { return new Rule(fields); }

    /** Whether this rule matches the facts at {@code now}, in milliseconds since the epoch. */
    public boolean matches(Facts facts, long now) {
        if (expiresAt != null && now >= expiresAt) return false;
        Release release = facts.subject.release;
        switch (kind) {
            case EXACT_FILE: return sha256.equals(facts.subject.sha256);
            case RELEASE: return scope.matches(release);
            case SIGNER: return release != null && release.signers.digests().contains(certificate);
            case PACKAGE_NAME: return release != null && release.packageName.equals(packageName);
            case PERMISSION: return facts.permissions != null && facts.permissions.contains(permission);
            case MANIFEST: return facts.signals != null && facts.signals.contains(signal);
            default: throw new AssertionError(kind);
        }
    }

    /** The evidence this rule gives when it matches: its ID and version are the evidence ID. */
    public Observation observation() { return observation; }

    /**
     * One canonical line, the same as tools/check_rules.py gives, so the two readers can be compared. The explanation
     * is free text, so it comes last.
     */
    public String summary() {
        List<String> match = new ArrayList<>();
        for (Map.Entry<String, String> entry : predicates.entrySet()) match.add(entry.getKey() + "=" + entry.getValue());
        String reviewText = review == null ? "-"
            : review.reviewer + "/" + review.independenceGroup + "/" + review.date + "/" + (review.promotes ? "promotes" : "holds");
        return id + ":v" + version + " " + kind.strength + " " + category.wire + " source=" + source + " group=" + group
            + " review=" + reviewText + " expires=" + (expires == null ? "-" : expires) + " match=" + String.join(";", match)
            + " explanation=" + explanation;
    }

    private String put(String key, String value) {
        predicates.put(key, value);
        return value;
    }

    /** The table reads a review only on an exact file or a release, and promotes only what is labelled harmful. */
    private Review review(Fields r) throws RuleFormatException {
        r.only(REVIEW, List.of());
        if (kind != Kind.EXACT_FILE && kind != Kind.RELEASE) {
            throw new RuleFormatException(Fields.where(r.path) + ": a review is read only on an exact file or a release");
        }
        String reviewer = r.name("reviewer");
        String reviewGroup = r.name("group");
        String date = r.date("date");
        boolean promotes = r.bool("promotes");
        if (promotes && !category.isHarmful()) {
            throw r.error("promotes", "only surveillance-associated or malware can be promoted");
        }
        return new Review(reviewer, reviewGroup, date, promotes);
    }

    private static String packageName(Fields m, String key) throws RuleFormatException {
        String value = m.string(key);
        if (!PackageNames.isValid(value)) throw m.error(key, "not a name Android accepts");
        return value;
    }

    /** The exact current signers: 1 to 16 certificate digests, sorted and unique, so a set has one spelling. */
    private static List<String> signers(Fields m) throws RuleFormatException {
        List<Object> items = m.array("signers");
        if (items.isEmpty() || items.size() > MAX_SIGNERS) throw m.error("signers", "not 1 to " + MAX_SIGNERS + " certificates");
        List<String> digests = new ArrayList<>();
        for (int i = 0; i < items.size(); i++) {
            Object item = items.get(i);
            if (!(item instanceof String) || !((String) item).matches("[0-9a-f]{64}")) {
                throw m.error("signers[" + i + "]", "not a lowercase SHA-256 digest");
            }
            String digest = (String) item;
            if (!digests.isEmpty() && digests.get(digests.size() - 1).compareTo(digest) >= 0) {
                throw m.error("signers[" + i + "]", "not after the one before: sorted and unique");
            }
            digests.add(digest);
        }
        return digests;
    }
}
