package org.freedonia.bloodhound.server.findings;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * For the schedulers that synthesise findings centrally from stored fingerprints (CVE_CORRELATION,
 * EOL_CORRELATION): which targets have an open finding that the current fingerprints no longer
 * produce, and so must be re-synthesised now to resolve it. Pure.
 *
 * <p>Why: those schedulers only re-ingest a target when its cache data is newer than its last
 * synthesis run - a watermark that moves with NVD/endoflife.date refreshes (7 and 14 days), not
 * with the fingerprints. A technology dropping out of a host's fingerprint (an upgrade, a
 * decommissioned host, or a technology that was only ever the redirect destination's) therefore
 * left its TECH_* finding open until some unrelated cache refresh happened to re-synthesise the
 * target - and never, for a target with no remaining match at all, since the schedulers skipped
 * targets with nothing to report. Those findings were effectively immortal.
 *
 * <p>Only the "open but no longer produced" direction triggers: after one ingest those findings
 * are resolved, so the condition clears and cannot re-fire every tick (which would recreate the
 * scan_run/notification-per-tick bug the watermark exists to stop). The opposite direction - a
 * newly fingerprinted host matching an already-cached version - is still left to the watermark,
 * because a produced finding that is not open may be DISMISSED or ACCEPTED_RISK, and that state
 * would never clear.
 */
public final class StaleSynthesizedFindings {

    private StaleSynthesizedFindings() {}

    /**
     * @param openByTarget the module's open findings per target
     * @param producedByTarget the findings the current data produces per target, in the exact form
     *     they will be ingested (after any asset disambiguation) - a target absent here produces none
     */
    public static Set<UUID> targetsWithStaleOpenFindings(
            Map<UUID, List<OpenFindingKey>> openByTarget, Map<UUID, List<FindingPayload>> producedByTarget) {
        Set<UUID> stale = new LinkedHashSet<>();
        openByTarget.forEach((targetId, open) -> {
            Set<String> produced = new HashSet<>();
            for (FindingPayload finding : producedByTarget.getOrDefault(targetId, List.of())) {
                produced.add(finding.ruleId() + " " + finding.affectedAsset());
            }
            if (open.stream().anyMatch(key -> !produced.contains(key.dedupKey()))) {
                stale.add(targetId);
            }
        });
        return stale;
    }
}
