package com.zfkirke0109.threatscanner.engine.policy;

import com.zfkirke0109.threatscanner.engine.report.Verdict;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * Issue 10.1: the one table every verdict comes from (docs/Execution_Plan.md, issue 10). In order:
 * <ol>
 * <li>A withdrawn record is dropped; another source's record for the same file stays.</li>
 * <li>A known-good release sets aside weaker evidence: a signer, a package name, a permission or a manifest signal.</li>
 * <li>A known-good release or the project's test marker together with threat evidence it cannot set aside, or an
 * exact file or release labelled potentially unwanted together with one labelled harmful, is a disagreement:
 * a review, with both sides as evidence.</li>
 * <li>Without threat evidence: self-test if the marker matched, otherwise no known match.</li>
 * <li>High confidence needs, without disagreement, an exact file or a release labelled surveillance or malware whose
 * review promotes it, by a reviewer outside the observation's independence group. The decision names that evidence as
 * confirmed (issue 10.4).</li>
 * <li>Any other threat evidence is a review.</li>
 * </ol>
 * The user's exception that covers all threat evidence marks the decision and changes nothing else. The table reads
 * a review only on an exact file or a release, so no data can promote a signer, name, permission or manifest signal.
 */
public final class EvidencePolicy {
    /** Strongest first; then a total order on the fields, so that the input order never matters. */
    private static final Comparator<Observation> ORDER = Comparator
        .comparingInt((Observation o) -> -o.kind.specificity)
        .thenComparing(o -> o.kind)
        .thenComparing(o -> o.category)
        .thenComparing(o -> o.source)
        .thenComparing(o -> o.evidenceId)
        .thenComparing(o -> o.independenceGroup)
        .thenComparing(o -> o.review, Comparator.nullsFirst(Comparator
            .comparing((Review r) -> r.reviewer)
            .thenComparing(r -> r.independenceGroup)
            .thenComparing(r -> r.date)
            .thenComparing(r -> r.promotes)))
        .thenComparing(o -> o.explanation, Comparator.nullsFirst(Comparator.<String>naturalOrder()));

    private EvidencePolicy() {}

    public static Decision decide(Subject subject, List<Observation> observations, Set<Withdrawal> withdrawals,
                                  List<LocalException> exceptions, long now) {
        Objects.requireNonNull(subject, "subject");
        EnumSet<Decision.Flag> flags = EnumSet.noneOf(Decision.Flag.class);
        TreeSet<Observation> threats = new TreeSet<>(ORDER);
        TreeSet<Observation> knownGood = new TreeSet<>(ORDER);
        TreeSet<Observation> markers = new TreeSet<>(ORDER);
        for (Observation observation : observations) {
            Objects.requireNonNull(observation, "observation");
            if (observation.kind == Kind.RELEASE && subject.release == null) {
                throw new IllegalArgumentException("Release evidence needs a verified release");
            }
            if (withdrawn(observation, withdrawals)) {
                flags.add(Decision.Flag.WITHDRAWN);
            } else if (observation.category == Category.KNOWN_GOOD) {
                knownGood.add(observation);
            } else if (observation.category == Category.TEST_MARKER) {
                markers.add(observation);
            } else {
                threats.add(observation);
            }
        }

        List<Observation> setAside = new ArrayList<>();
        if (!knownGood.isEmpty()) {
            for (Observation threat : List.copyOf(threats)) {
                if (!threat.kind.isSpecific()) {
                    threats.remove(threat);
                    setAside.add(threat);
                }
            }
            if (!setAside.isEmpty()) flags.add(Decision.Flag.SET_ASIDE);
        }
        boolean disagreement = !threats.isEmpty() && (!knownGood.isEmpty() || !markers.isEmpty() || labelsDisagree(threats));
        if (disagreement) flags.add(Decision.Flag.DISAGREEMENT);

        if (threats.isEmpty()) {
            if (!markers.isEmpty()) return new Decision(Verdict.SELF_TEST, List.copyOf(markers), List.of(), setAside, flags);
            return new Decision(Verdict.NO_KNOWN_MATCH, List.of(), List.of(), setAside, flags);
        }
        List<Observation> confirmed = disagreement ? List.of()
            : threats.stream().filter(EvidencePolicy::promotes).collect(Collectors.toList());
        boolean high = !confirmed.isEmpty();
        List<Observation> evidence = new ArrayList<>(threats);
        if (disagreement) {
            evidence.addAll(knownGood);
            evidence.addAll(markers);
        }
        for (LocalException exception : exceptions) {
            if (exception.appliesTo(subject, now) && threats.stream().allMatch(exception::covers)) {
                flags.add(Decision.Flag.EXCEPTED);
                break;
            }
        }
        return new Decision(high ? Verdict.HIGH_CONFIDENCE : Verdict.REVIEW, evidence, confirmed, setAside, flags);
    }

    private static boolean withdrawn(Observation observation, Set<Withdrawal> withdrawals) {
        for (Withdrawal withdrawal : withdrawals) {
            if (withdrawal.withdraws(observation)) return true;
        }
        return false;
    }

    /** An exact file or release called potentially unwanted by one record and harmful by another. */
    private static boolean labelsDisagree(Set<Observation> threats) {
        boolean unwanted = false;
        boolean harmful = false;
        for (Observation threat : threats) {
            if (!threat.kind.isSpecific()) continue;
            unwanted |= threat.category == Category.PUA;
            harmful |= threat.category.isHarmful();
        }
        return unwanted && harmful;
    }

    private static boolean promotes(Observation threat) {
        Review review = threat.review;
        return threat.kind.isSpecific() && threat.category.isHarmful() && review != null && review.promotes
            && !review.independenceGroup.equals(threat.independenceGroup);
    }
}
