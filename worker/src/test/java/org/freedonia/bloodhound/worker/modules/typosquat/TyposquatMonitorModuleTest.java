package org.freedonia.bloodhound.worker.modules.typosquat;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.freedonia.bloodhound.worker.modules.common.FakeDns;
import org.freedonia.bloodhound.worker.modules.subdomain.SubdomainDnsResolver;
import org.freedonia.bloodhound.worker.modules.whois.WhoisFetcher;
import org.junit.jupiter.api.Test;

/**
 * A candidate whose lookups got no answer must neither raise nor resolve its findings (they are
 * keyed by candidate domain, so it is listed per host) and must not be persisted as unregistered.
 * Fake resolver; the screenshotter/page probe/WHOIS are inert mocks.
 */
class TyposquatMonitorModuleTest {

    private static final String BRAND = "example.com";

    private final FakeDns dns = new FakeDns();
    private final TyposquatMonitorModule module = new TyposquatMonitorModule(new TyposquatChecker(
            new SubdomainDnsResolver(dns),
            mock(WhoisFetcher.class),
            mock(TyposquatScreenshotter.class),
            mock(TyposquatPageProbe.class)));

    @SuppressWarnings("unchecked")
    private static List<String> persistedDomains(ModuleResult result) {
        return ((List<Map<String, Object>>) result.rawMetadata().get("candidates"))
                .stream().map(c -> (String) c.get("domain")).toList();
    }

    @Test
    void unknownCandidate_isListedUnevaluated_andNotPersistedAsUnregistered() throws Exception {
        List<PermutationGenerator.Candidate> candidates = PermutationGenerator.generate(BRAND);
        String flaky = candidates.get(0).domain();
        String registered = candidates.get(1).domain();
        dns.fail(flaky).a(registered, "198.51.100.7");

        ModuleResult result = module.execute(new ScanContext(UUID.randomUUID(), BRAND, List.of(), Map.of()));

        assertThat(UnevaluatedRules.byHostFrom(result.rawMetadata())).containsOnlyKeys(flaky);
        assertThat(UnevaluatedRules.byHostFrom(result.rawMetadata()).get(flaky)).containsExactlyInAnyOrder(
                "TYPOSQUAT_DOMAIN_REGISTERED", "BRAND_TYPOSQUAT_MX_CONFIGURED", "BRAND_TYPOSQUAT_HOSTING_LIVE_SITE");
        assertThat(persistedDomains(result)).doesNotContain(flaky).contains(registered);
        assertThat(result.findings()).extracting(RawFinding::affectedAsset).containsOnly(registered);
    }

    @Test
    void everyLookupAnswered_noUnevaluatedKey() throws Exception {
        ModuleResult result = module.execute(new ScanContext(UUID.randomUUID(), BRAND, List.of(), Map.of()));

        assertThat(result.rawMetadata()).doesNotContainKey(UnevaluatedRules.BY_HOST_METADATA_KEY);
        assertThat(persistedDomains(result)).hasSize(PermutationGenerator.generate(BRAND).size());
    }
}
