package org.freedonia.bloodhound.worker.modules.tls;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Set;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.junit.jupiter.api.Test;

class TlsAnalysisModuleMetadataTest {

    private static TlsAnalysisModule.HostEvaluation host(String hostname, Set<String> unevaluated) {
        return new TlsAnalysisModule.HostEvaluation(hostname, new TlsDecisionLogic.Evaluation(List.of(), unevaluated));
    }

    @Test
    void inconclusiveHost_listedPerHost_othersNot() {
        Map<String, Object> metadata = TlsAnalysisModule.metadata(
                List.of(
                        host("example.com", Set.of()),
                        host("api.example.com", Set.of("TLS_NO_POST_QUANTUM_KEY_EXCHANGE"))),
                List.of("example.com", "api.example.com"),
                3);
        assertThat(metadata)
                .containsEntry("hostsCovered", List.of("example.com", "api.example.com"))
                .containsEntry("hostsAttempted", 3);
        assertThat(UnevaluatedRules.byHostFrom(metadata))
                .isEqualTo(Map.of("api.example.com", Set.of("TLS_NO_POST_QUANTUM_KEY_EXCHANGE")));
        assertThat(UnevaluatedRules.from(metadata)).as("never rule-wide").isEmpty();
    }

    @Test
    void everyHostEvaluated_noUnevaluatedKey() {
        Map<String, Object> metadata =
                TlsAnalysisModule.metadata(List.of(host("example.com", Set.of())), List.of("example.com"), 1);
        assertThat(metadata).doesNotContainKey(UnevaluatedRules.BY_HOST_METADATA_KEY);
    }
}
