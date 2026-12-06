package com.zfkirke0109.threatscanner.engine.rules;

import com.zfkirke0109.threatscanner.engine.policy.Observation;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Issue 10.2: a versioned set of declarative rules in the {@code ats-rules-v1} format, read by a strict, bounded reader:
 * at most 1 MiB of UTF-8 JSON, 2,000 rules, nesting depth 6, no duplicate keys and only the fields the format has.
 * {@code tools/check_rules.py} applies the same schema on the host and in CI, and {@code tests/rule-vectors} holds both
 * readers to the same answers. A rule set only supplies observations; {@code EvidencePolicy} decides.
 */
public final class RuleSet {
    public static final String FORMAT = "ats-rules-v1";
    public static final int MAX_BYTES = 1 << 20;
    public static final int MAX_RULES = 2000;
    public static final int MAX_DEPTH = 6;
    public static final long MAX_REVISION = 999_999_999L;
    /** The most fields any object of the format has, with room to spare. */
    static final int MAX_MEMBERS = 16;

    private static final List<String> FIELDS = List.of("format", "revision", "rules");

    /** The rule set's own version, which a maintainer raises with every change. */
    public final long revision;
    public final List<Rule> rules;

    private RuleSet(long revision, List<Rule> rules) {
        this.revision = revision;
        this.rules = List.copyOf(rules);
    }

    public static RuleSet parse(byte[] json) throws RuleFormatException {
        if (json.length > MAX_BYTES) throw new RuleFormatException("A rule set is at most " + MAX_BYTES + " bytes");
        Fields top = Fields.of(StrictJson.parse(json, MAX_DEPTH, MAX_RULES, MAX_MEMBERS, Rule.MAX_EXPLANATION), "");
        top.only(FIELDS, List.of());
        if (!FORMAT.equals(top.string("format"))) throw top.error("format", "not " + FORMAT);
        long revision = top.integer("revision", 1, MAX_REVISION);
        // The reader refuses any array of more than MAX_RULES items, this one included.
        List<Object> items = top.array("rules");
        List<Rule> rules = new ArrayList<>(items.size());
        Set<String> ids = new HashSet<>();
        for (int i = 0; i < items.size(); i++) {
            String path = "rules[" + i + "]";
            Rule rule = Rule.read(Fields.of(items.get(i), path));
            if (!ids.add(rule.id)) throw new RuleFormatException(path + ".id: another rule has this ID");
            rules.add(rule);
        }
        return new RuleSet(revision, rules);
    }

    /** The observations of every rule that matches, in the set's order. */
    public List<Observation> match(Facts facts, long now) {
        List<Observation> matched = new ArrayList<>();
        for (Rule rule : rules) {
            if (rule.matches(facts, now)) matched.add(rule.observation());
        }
        return matched;
    }
}
