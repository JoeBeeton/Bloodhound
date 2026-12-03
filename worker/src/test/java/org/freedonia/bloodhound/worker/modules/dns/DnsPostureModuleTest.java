package org.freedonia.bloodhound.worker.modules.dns;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Set;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.junit.jupiter.api.Test;

/** The module's result metadata: the contract central-server reads to keep skipped rules' open findings open. */
class DnsPostureModuleTest {

    @Test
    void unevaluatedRules_andTheLookupsBehindThem_areReported() {
        Map<String, Object> metadata = DnsPostureModule.metadata(
                "example.com", 2, 0, Set.of("DNS_DMARC_MISSING"), List.of("_dmarc.example.com TXT"));

        assertThat(UnevaluatedRules.from(metadata)).containsExactly("DNS_DMARC_MISSING");
        assertThat(metadata).containsEntry("dnsLookupsUnknown", List.of("_dmarc.example.com TXT"));
        assertThat(metadata).containsEntry("nameserversChecked", 2);
    }

    @Test
    void fullyEvaluatedRun_reportsNoUnevaluatedRules() {
        Map<String, Object> metadata = DnsPostureModule.metadata("example.com", 2, 0, Set.of(), List.of());

        assertThat(UnevaluatedRules.from(metadata)).isEmpty();
        assertThat(metadata).doesNotContainKeys(UnevaluatedRules.METADATA_KEY, "dnsLookupsUnknown");
    }
}
