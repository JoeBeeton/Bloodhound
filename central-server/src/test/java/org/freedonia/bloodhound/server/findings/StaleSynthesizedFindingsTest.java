package org.freedonia.bloodhound.server.findings;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class StaleSynthesizedFindingsTest {

    private static final UUID A = UUID.randomUUID();
    private static final UUID B = UUID.randomUUID();
    private static final UUID C = UUID.randomUUID();

    private static OpenFindingKey open(String rule, String asset) {
        return new OpenFindingKey(UUID.randomUUID(), rule, asset);
    }

    private static FindingPayload produced(String rule, String asset) {
        return new FindingPayload(rule, "HIGH", "EXPOSURE", "t", "d", asset, Map.of());
    }

    @Test
    void onlyTargetsWithAnOpenFindingNoLongerProducedAreStale() {
        Map<UUID, List<OpenFindingKey>> openByTarget = Map.of(
                // still produced exactly - not stale
                A, List.of(open("TECH_KNOWN_CVE", "example.com (nginx)")),
                // one of two gone - stale
                B, List.of(open("TECH_KNOWN_CVE", "www.example.com (nginx)"), open("TECH_KNOWN_CVE", "www.example.com (jQuery)")),
                // nothing produced at all any more - stale
                C, List.of(open("TECH_KNOWN_EXPLOITED_VULNERABILITY", "api.example.com (PHP)")));
        Map<UUID, List<FindingPayload>> producedByTarget = Map.of(
                A, List.of(produced("TECH_KNOWN_CVE", "example.com (nginx)"), produced("TECH_KNOWN_CVE", "example.com (PHP)")),
                B, List.of(produced("TECH_KNOWN_CVE", "www.example.com (nginx)")));

        assertThat(StaleSynthesizedFindings.targetsWithStaleOpenFindings(openByTarget, producedByTarget))
                .containsExactlyInAnyOrder(B, C);
    }

    @Test
    void sameAssetUnderAnotherRule_isStale() {
        // An EOL_APPROACHING finding whose release has since gone EOL is produced as EOL_SOFTWARE_DETECTED.
        assertThat(StaleSynthesizedFindings.targetsWithStaleOpenFindings(
                        Map.of(A, List.of(open("TECH_EOL_APPROACHING", "example.com (PHP)"))),
                        Map.of(A, List.of(produced("TECH_EOL_SOFTWARE_DETECTED", "example.com (PHP)")))))
                .containsExactly(A);
    }

    @Test
    void producedButNotOpen_isNotStale() {
        // Could be DISMISSED/ACCEPTED_RISK - triggering on it would re-fire every tick.
        assertThat(StaleSynthesizedFindings.targetsWithStaleOpenFindings(
                        Map.of(), Map.of(A, List.of(produced("TECH_KNOWN_CVE", "example.com (nginx)")))))
                .isEmpty();
    }
}
