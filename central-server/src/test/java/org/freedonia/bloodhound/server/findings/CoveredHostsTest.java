package org.freedonia.bloodhound.server.findings;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

class CoveredHostsTest {

    @ParameterizedTest
    @CsvSource(
            delimiter = '|',
            value = {
                "api.example.com|api.example.com",
                "API.Example.com.|api.example.com",
                "mail.example.com:143|mail.example.com",
                "www.example.com: __cf_bm|www.example.com",
                "www.example.com: TLSv1.1|www.example.com",
                "https://cdn.example.com/media/report.pdf|cdn.example.com",
                "http://www.example.com/app/uploads/a b.pdf|www.example.com",
                "ApplicationGatewayAffinity|",
            })
    void hostOf_everyAffectedAssetShapeInProd(String asset, String expectedHost) {
        assertThat(CoveredHosts.hostOf(asset)).isEqualTo(expectedHost);
    }

    @Test
    void inScope_uncoveredHostOutOfScope_hostlessAssetStaysInScope() {
        Set<String> covered = Set.of("example.com", "api.example.com");
        assertThat(CoveredHosts.inScope("api.example.com: sid", covered)).isTrue();
        assertThat(CoveredHosts.inScope("verify.example.com", covered)).isFalse();
        assertThat(CoveredHosts.inScope("ApplicationGatewayAffinity", covered)).isTrue();
        assertThat(CoveredHosts.inScope("verify.example.com", null)).isTrue();
    }

    @Test
    void from_onlyHostKeyedModulesThatReportIt() {
        Map<String, Object> meta = Map.of("hostsCovered", List.of("Example.com"), "hostsAttempted", 2);
        assertThat(CoveredHosts.from("HTTP_HEADERS", meta)).containsExactly("example.com");
        assertThat(CoveredHosts.from("PORT_SCAN_LIGHT", meta)).containsExactly("example.com");
        // Findings keyed by document URL, which may be on another host - stays target-wide.
        assertThat(CoveredHosts.from("DOCUMENT_METADATA", meta)).isNull();
        assertThat(CoveredHosts.from("DNS_ANALYSIS", meta)).isNull();
        // An older worker that doesn't report hostsCovered keeps the previous behaviour.
        assertThat(CoveredHosts.from("TLS_ANALYSIS", Map.of())).isNull();
        assertThat(CoveredHosts.from("TLS_ANALYSIS", null)).isNull();
    }
}
