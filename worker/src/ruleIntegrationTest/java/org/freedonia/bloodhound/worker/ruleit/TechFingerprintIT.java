package org.freedonia.bloodhound.worker.ruleit;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.worker.modules.fingerprint.FingerprintModule;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.ExtendWith;

/**
 * TECH_FINGERPRINT emits no findings of its own (its fingerprints drive the central TECH_* rules),
 * so this pins the metadata: a host is credited only with what it served itself.
 */
@ExtendWith(RuleFixture.class)
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class TechFingerprintIT {

    @Test
    void hostRedirectingOffHost_isFingerprintedFromItsOwnRedirectOnly() throws Exception {
        ModuleResult result = ScanSupport.run(new FingerprintModule(), FixtureHosts.TECH_REDIRECT);

        Map<String, Object> entry = onlyEntry(result);
        assertThat(entry).containsEntry("hostname", FixtureHosts.TECH_REDIRECT);
        assertThat(technologyNames(entry))
                .contains("nginx")
                // HEADERS_MISSING, the destination, answers with Server: Apache/2.4.41.
                .doesNotContain("Apache");
        assertThat(entry).containsEntry("evaluated", true);
        assertThat(entry.get("response"))
                .isEqualTo(Map.of(
                        "kind", "NO_DOCUMENT",
                        "reason", "off-host-redirect",
                        "redirectsTo", "https://" + FixtureHosts.HEADERS_MISSING + "/"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> onlyEntry(ModuleResult result) {
        List<Map<String, Object>> fingerprints = (List<Map<String, Object>>) result.rawMetadata().get("fingerprints");
        assertThat(fingerprints).hasSize(1);
        return fingerprints.get(0);
    }

    @SuppressWarnings("unchecked")
    private static List<String> technologyNames(Map<String, Object> entry) {
        return ((List<Map<String, Object>>) entry.get("technologies")).stream()
                .map(t -> String.valueOf(t.get("name")))
                .toList();
    }
}
