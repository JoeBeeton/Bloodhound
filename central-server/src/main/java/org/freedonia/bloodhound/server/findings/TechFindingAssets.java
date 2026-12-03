package org.freedonia.bloodhound.server.findings;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The affected_asset of a TECH_* finding (TECH_KNOWN_CVE, TECH_KNOWN_EXPLOITED_VULNERABILITY,
 * TECH_EOL_SOFTWARE_DETECTED, TECH_EOL_APPROACHING). Those rules report one finding per
 * (host, technology), so the bare hostname is not enough: findings are keyed on (rule, asset) and
 * a host running nginx, PHP and jQuery used to keep only whichever came first.
 *
 * <p>Uses the {@code host (label)} shape EXPOSURE_LIVE_SECRET_DETECTED already established, which
 * AssetHostKey (compound engine) maps back to the host. The label is the technology name WITHOUT
 * the version, so an upgrade from one vulnerable version to another keeps the same key and the
 * open finding is touched - FindingRepository#touch refreshes its title, severity and evidence -
 * rather than resolved and re-created with a new first-seen date. The version stays in the title
 * and evidence.
 */
public final class TechFindingAssets {

    private TechFindingAssets() {}

    public static String of(String hostname, String technology) {
        return hostname + " (" + technology + ")";
    }

    /**
     * One host can legitimately report the same technology at two versions (a page loading two
     * jQuery copies is common). Those findings would share {@code host (jQuery)}; only in that case
     * each one's label also carries its version ({@code host (jQuery 1.12.4)}), so every version
     * keeps its own finding and the outcome does not depend on input order. Relies on the
     * {@code technology}/{@code version} evidence keys every TECH_* emitter sets; a payload without
     * them is left alone.
     */
    public static List<FindingPayload> disambiguateVersions(List<FindingPayload> findings) {
        Map<String, Integer> countByKey = new LinkedHashMap<>();
        for (FindingPayload f : findings) {
            countByKey.merge(f.ruleId() + " " + f.affectedAsset(), 1, Integer::sum);
        }
        List<FindingPayload> result = new ArrayList<>(findings.size());
        for (FindingPayload f : findings) {
            boolean shared = countByKey.get(f.ruleId() + " " + f.affectedAsset()) > 1;
            Object technology = f.evidence() == null ? null : f.evidence().get("technology");
            Object version = f.evidence() == null ? null : f.evidence().get("version");
            String expected = technology == null ? null : " (" + technology + ")";
            if (!shared || version == null || expected == null || !f.affectedAsset().endsWith(expected)) {
                result.add(f);
                continue;
            }
            String host = f.affectedAsset().substring(0, f.affectedAsset().length() - expected.length());
            result.add(new FindingPayload(
                    f.ruleId(),
                    f.severity(),
                    f.category(),
                    f.title(),
                    f.description(),
                    of(host, technology + " " + version),
                    f.evidence()));
        }
        return result;
    }
}
