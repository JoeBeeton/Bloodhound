package org.freedonia.bloodhound.common.scanmodule;

import java.util.Collection;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The contract by which a module says "I could not evaluate these rules this run - leave their
 * open findings alone", shared by the worker (which writes it into {@link ModuleResult#rawMetadata()})
 * and central-server (which reads it before reconciling).
 *
 * <p>Why it exists: reconciliation resolves every open finding a module did not re-report. That
 * is right when the module looked and the issue is gone, and wrong when the module could not
 * look - DNS_POSTURE skipping DNS_DMARC_MISSING because the {@code _dmarc} lookup got SERVFAIL
 * would otherwise flip a real, open finding to RESOLVED and recreate it, with a fresh first-seen
 * date, on the next run. It is the rule-level counterpart of the host-level {@code hostsCovered}
 * mechanism (central-server's CoveredHosts), and job-level failure stays the tool for "could not
 * evaluate anything".
 *
 * <p>Findings the module DOES report for a listed rule are still inserted/refreshed as normal;
 * the list only stops the rule's unreported open findings from being resolved.
 */
public final class UnevaluatedRules {

    /** rawMetadata key: a list of rule ids. */
    public static final String METADATA_KEY = "unevaluatedRules";

    /**
     * rawMetadata key: a map of hostname to a list of rule ids - the same contract, scoped to the
     * open findings whose affected_asset names that host. For per-host fan-out modules
     * (HTTP_HEADERS), where one host's response was not gradeable this run while the other 40
     * were: listing the rule under {@link #METADATA_KEY} would pin that rule's stale findings on
     * every host, and leaving it out would resolve the one host's real findings.
     */
    public static final String BY_HOST_METADATA_KEY = "unevaluatedRulesByHost";

    private UnevaluatedRules() {}

    /**
     * The per-host listing, hostnames lowercased with any trailing dot dropped (the form
     * central-server's asset host extraction produces), or an empty map when absent or malformed.
     */
    public static Map<String, Set<String>> byHostFrom(Map<String, Object> rawMetadata) {
        if (rawMetadata == null || !(rawMetadata.get(BY_HOST_METADATA_KEY) instanceof Map<?, ?> byHost)) {
            return Map.of();
        }
        Map<String, Set<String>> result = new java.util.HashMap<>();
        byHost.forEach((host, rules) -> {
            if (host == null || !(rules instanceof Collection<?> ruleList)) {
                return;
            }
            String normalised = String.valueOf(host).trim().toLowerCase(java.util.Locale.ROOT);
            if (normalised.endsWith(".")) {
                normalised = normalised.substring(0, normalised.length() - 1);
            }
            Set<String> ids = ruleList.stream()
                    .filter(Objects::nonNull)
                    .map(String::valueOf)
                    .filter(rule -> !rule.isBlank())
                    .collect(Collectors.toUnmodifiableSet());
            if (!normalised.isEmpty() && !ids.isEmpty()) {
                result.merge(normalised, ids, (a, b) -> {
                    Set<String> merged = new java.util.HashSet<>(a);
                    merged.addAll(b);
                    return Set.copyOf(merged);
                });
            }
        });
        return Map.copyOf(result);
    }

    /** The listed rule ids, or an empty set when the module listed none (or is an older worker). */
    public static Set<String> from(Map<String, Object> rawMetadata) {
        if (rawMetadata == null || !(rawMetadata.get(METADATA_KEY) instanceof Collection<?> rules)) {
            return Set.of();
        }
        return rules.stream()
                .filter(Objects::nonNull)
                .map(String::valueOf)
                .filter(rule -> !rule.isBlank())
                .collect(Collectors.toUnmodifiableSet());
    }
}
