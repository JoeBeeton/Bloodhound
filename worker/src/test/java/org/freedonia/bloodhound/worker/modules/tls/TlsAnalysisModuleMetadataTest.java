package org.freedonia.bloodhound.worker.modules.tls;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.freedonia.bloodhound.common.scanmodule.PostQuantumByHost;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.junit.jupiter.api.Test;

class TlsAnalysisModuleMetadataTest {

    private static TlsAnalysisModule.HostEvaluation host(String hostname, Set<String> unevaluated) {
        return new TlsAnalysisModule.HostEvaluation(hostname, new TlsDecisionLogic.Evaluation(List.of(), unevaluated), null);
    }

    /** A fetch whose modern handshake succeeded, as TlsFetcher builds it. */
    private static TlsFetchResult fetched(boolean tls13, PostQuantumKeyExchangeProbe.Result postQuantum) {
        return new TlsFetchResult(
                Instant.now().plusSeconds(86400 * 90), true, "TLS_AES_128_GCM_SHA256", false, false, true, null,
                "CN=Example CA", null, List.of("example.com"), "SHA256withRSA", "RSA", 2048, false,
                tls13 ? "TLSv1.3" : "TLSv1.2", tls13, null, postQuantum);
    }

    /** The weak-suite-only path: no modern handshake, so no protocol and no TLS 1.3 probe. */
    private static TlsFetchResult weakSuiteOnly() {
        return new TlsFetchResult(
                null, true, null, false, false, true, null, null, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", null, null, null,
                null, false, null, false, null, null);
    }

    private static TlsAnalysisModule.HostEvaluation evaluated(String hostname, TlsFetchResult r) {
        return new TlsAnalysisModule.HostEvaluation(
                hostname, TlsDecisionLogic.evaluate(hostname, r, Instant.now()), TlsAnalysisModule.postQuantumStatus(r));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Map<String, String>> postQuantumByHost(Map<String, Object> metadata) {
        return (Map<String, Map<String, String>>) metadata.get(PostQuantumByHost.METADATA_KEY);
    }

    @Test
    void postQuantumByHost_statusPerHost_forEveryCase() {
        Map<String, Object> metadata = TlsAnalysisModule.metadata(
                List.of(
                        evaluated("example.com", fetched(true, new PostQuantumKeyExchangeProbe.Result(
                                PostQuantumKeyExchangeProbe.Status.SUPPORTED, "X25519MLKEM768", null, null))),
                        evaluated("api.example.com", fetched(true, new PostQuantumKeyExchangeProbe.Result(
                                PostQuantumKeyExchangeProbe.Status.NOT_SUPPORTED, null, "handshake_failure", null))),
                        evaluated("old.example.com", fetched(false, null)),
                        evaluated("flaky.example.com", fetched(true, new PostQuantumKeyExchangeProbe.Result(
                                PostQuantumKeyExchangeProbe.Status.UNKNOWN, null, null, "timeout"))),
                        evaluated("notrun.example.com", fetched(true, null)),
                        evaluated("3des.example.com", weakSuiteOnly())),
                // down.example.com was attempted but its fetch threw - HostFanOut leaves it out of
                // the evaluations entirely.
                List.of("example.com", "api.example.com", "old.example.com", "flaky.example.com",
                        "notrun.example.com", "3des.example.com"),
                7);

        assertThat(postQuantumByHost(metadata))
                .isEqualTo(Map.of(
                        "example.com", Map.of("status", "SUPPORTED", "group", "X25519MLKEM768"),
                        "api.example.com", Map.of("status", "NOT_SUPPORTED"),
                        "old.example.com", Map.of("status", "NO_TLS13"),
                        "flaky.example.com", Map.of("status", "UNKNOWN"),
                        "notrun.example.com", Map.of("status", "UNKNOWN")))
                .as("fetch failed, and weak-suite-only, are both absent")
                .doesNotContainKeys("down.example.com", "3des.example.com");
    }

    @Test
    void postQuantumStatus_onlySupportedCarriesAGroup() {
        assertThat(TlsAnalysisModule.postQuantumStatus(fetched(true, new PostQuantumKeyExchangeProbe.Result(
                        PostQuantumKeyExchangeProbe.Status.SUPPORTED, "SecP384r1MLKEM1024", null, null))))
                .isEqualTo(new TlsAnalysisModule.PostQuantumStatus(PostQuantumByHost.Status.SUPPORTED, "SecP384r1MLKEM1024"));
        assertThat(TlsAnalysisModule.postQuantumStatus(fetched(false, null)).group()).isNull();
        assertThat(TlsAnalysisModule.postQuantumStatus(weakSuiteOnly())).isNull();
    }

    @Test
    void sharedGroupNames_matchWhatTheProbeOffers() {
        // central-server only accepts these names from the worker - they must not drift apart.
        assertThat(PostQuantumByHost.KNOWN_GROUPS).containsExactlyInAnyOrderElementsOf(PostQuantumKeyExchangeProbe.OFFERED_GROUP_NAMES);
    }

    @Test
    void noHostWithAStatus_noPostQuantumKey() {
        Map<String, Object> metadata = TlsAnalysisModule.metadata(
                List.of(evaluated("3des.example.com", weakSuiteOnly())), List.of("3des.example.com"), 1);
        assertThat(metadata).doesNotContainKey(PostQuantumByHost.METADATA_KEY);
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

    @Test
    void hostWithoutACertificateChain_listsTheP256CaRuleAsUnevaluated() {
        TlsFetchResult inspected = new TlsFetchResult(
                Instant.now().plusSeconds(86400 * 90), true, "TLS_AES_128_GCM_SHA256", false, false, true, null,
                "CN=Example CA", null, List.of("example.com"), "SHA256withRSA", "RSA", 2048, false, "TLSv1.3", true,
                null, new PostQuantumKeyExchangeProbe.Result(
                        PostQuantumKeyExchangeProbe.Status.SUPPORTED, "X25519MLKEM768", null, null),
                new CaKeyInspector.Result(List.of(), true));
        Map<String, Object> metadata = TlsAnalysisModule.metadata(
                List.of(evaluated("example.com", inspected), evaluated("3des.example.com", weakSuiteOnly())),
                List.of("example.com", "3des.example.com"),
                2);
        assertThat(UnevaluatedRules.byHostFrom(metadata))
                .isEqualTo(Map.of("3des.example.com", Set.of("TLS_CERT_CHAIN_ECDSA_P256_CA")));
    }
}
