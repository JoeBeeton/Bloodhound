package org.freedonia.bloodhound.server.findings;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Pure dedup/resolution logic for one module's reported findings against a
 * target's currently-OPEN findings for that same module. Deliberately a pure
 * function of its inputs (no repository/DB access) so it's unit-testable
 * without a Spring context - see FindingReconcilerTest.
 *
 * <p>Design decision: a finding that was previously RESOLVED and then
 * reappears is treated as brand new (fresh id, fresh first_detected_scan_run_id)
 * rather than being "reopened" - this falls out naturally from only comparing
 * against {@code currentlyOpen}, which by construction excludes resolved rows.
 */
public final class FindingReconciler {

    private FindingReconciler() {}

    public static ReconciliationPlan reconcile(List<OpenFindingKey> currentlyOpen, List<FindingPayload> reported) {
        return reconcile(currentlyOpen, reported, null);
    }

    /**
     * @param coveredHosts the hosts this job actually scanned (see {@link CoveredHosts}), or null
     *     when the job speaks for the whole target. Only open findings on covered hosts can be
     *     resolved; the rest are left as they are. Matching reported findings against open ones
     *     still uses every open finding, so a reproduced finding is never inserted twice.
     */
    public static ReconciliationPlan reconcile(
            List<OpenFindingKey> currentlyOpen, List<FindingPayload> reported, Set<String> coveredHosts) {
        return reconcile(currentlyOpen, reported, coveredHosts, Set.of());
    }

    /**
     * @param unevaluatedRuleIds rules the module could not evaluate this run (see
     *     {@link org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules}) - their open
     *     findings are never resolved by this run. Reported findings for those rules are still
     *     inserted/touched as usual: "could not evaluate" can be partial (one MX host's lookup
     *     failed, another's confirmed dangling).
     */
    public static ReconciliationPlan reconcile(
            List<OpenFindingKey> currentlyOpen,
            List<FindingPayload> reported,
            Set<String> coveredHosts,
            Set<String> unevaluatedRuleIds) {
        return reconcile(currentlyOpen, reported, coveredHosts, unevaluatedRuleIds, Map.of());
    }

    /**
     * @param unevaluatedRulesByHost the per-host form of {@code unevaluatedRuleIds} (see
     *     {@link org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules#BY_HOST_METADATA_KEY}):
     *     an open finding is kept when its rule is listed for the host its affected_asset names
     *     ({@link CoveredHosts#hostOf}). Hostnames are expected normalised (lowercase, no trailing
     *     dot), as {@code UnevaluatedRules.byHostFrom} returns them. An asset with no recognisable
     *     host is not protected by this map.
     */
    public static ReconciliationPlan reconcile(
            List<OpenFindingKey> currentlyOpen,
            List<FindingPayload> reported,
            Set<String> coveredHosts,
            Set<String> unevaluatedRuleIds,
            Map<String, Set<String>> unevaluatedRulesByHost) {
        Map<String, OpenFindingKey> openByKey =
                currentlyOpen.stream().collect(Collectors.toMap(OpenFindingKey::dedupKey, Function.identity()));

        // Keyed maps/sets, not plain lists: a real duplicate-finding bug was caused by
        // `reported` itself containing more than one payload for the same (ruleId,
        // affectedAsset) - confirmed live, DOCUMENT_METADATA fans out over a target's root
        // plus every known subdomain (see HostFanOut), and when the same document is linked
        // from more than one of those hostnames, each host's scan independently downloads
        // and parses it, producing byte-for-byte duplicate findings that all land in one
        // `reported` list for a single ingest() call. Without this, three duplicates reported
        // meant three rows in toInsert. The first occurrence of a given key wins - arbitrary,
        // but no less arbitrary than which host HostFanOut happened to schedule first.
        Map<String, FindingPayload> toInsertByKey = new LinkedHashMap<>();
        Map<java.util.UUID, FindingPayload> toTouch = new LinkedHashMap<>();
        Map<String, FindingPayload> firstByKey = new HashMap<>();
        List<FindingPayload> collisions = new ArrayList<>();

        for (FindingPayload finding : reported) {
            String key = finding.ruleId() + " " + finding.affectedAsset();
            FindingPayload first = firstByKey.putIfAbsent(key, finding);
            if (first != null) {
                // A byte-for-byte copy loses nothing when merged. A *different* finding under the
                // same key does: it is a separate issue the emitter failed to give its own asset
                // (TECH_* used to report every technology on a host under the bare hostname, so
                // all but one vanished). Still dropped - the key is the row's identity - but
                // handed back so the caller can say so loudly.
                if (!first.equals(finding)) {
                    collisions.add(finding);
                }
                continue;
            }
            OpenFindingKey existing = openByKey.get(key);
            if (existing != null) {
                toTouch.put(existing.id(), finding);
            } else {
                toInsertByKey.put(key, finding);
            }
        }
        Set<String> reproducedKeys = firstByKey.keySet();

        List<java.util.UUID> toResolve = currentlyOpen.stream()
                .filter(k -> !reproducedKeys.contains(k.dedupKey()))
                .filter(k -> CoveredHosts.inScope(k.affectedAsset(), coveredHosts))
                .filter(k -> !unevaluatedRuleIds.contains(k.ruleId()))
                .filter(k -> !unevaluatedOnItsHost(k, unevaluatedRulesByHost))
                .map(OpenFindingKey::id)
                .toList();

        return new ReconciliationPlan(
                List.copyOf(toInsertByKey.values()),
                List.copyOf(toTouch.keySet()),
                toResolve,
                Map.copyOf(toTouch),
                List.copyOf(collisions));
    }

    private static boolean unevaluatedOnItsHost(OpenFindingKey key, Map<String, Set<String>> unevaluatedRulesByHost) {
        if (unevaluatedRulesByHost.isEmpty()) {
            return false;
        }
        String host = CoveredHosts.hostOf(key.affectedAsset());
        return host != null && unevaluatedRulesByHost.getOrDefault(host, Set.of()).contains(key.ruleId());
    }
}
