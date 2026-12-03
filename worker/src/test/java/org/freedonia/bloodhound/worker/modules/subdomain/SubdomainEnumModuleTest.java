package org.freedonia.bloodhound.worker.modules.subdomain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.worker.modules.common.FakeDns;
import org.junit.jupiter.api.Test;

/**
 * Covers {@link SubdomainEnumModule#excludeCnamedHosts}, the fix for a confirmed false-positive
 * class in {@code SUBDOMAIN_NS_DELEGATION_TAKEOVER}: a hostname with a CNAME cannot also carry an
 * independent NS delegation (RFC 1035 S3.6.2), but {@link SubdomainDnsResolver}'s NS lookup goes
 * through dnsjava's {@code Lookup}, which transparently follows CNAME chains - so without this
 * filter, a CNAME'd hostname whose target happens to live in a zone hosted by a known cloud DNS
 * provider (e.g. Route53) gets that provider's nameservers misattributed to it, and
 * {@link NsTakeoverChecker} then "confirms" a takeover of a delegation that was never real.
 */
class SubdomainEnumModuleTest {

    @Test
    void cnamedHostname_excludedFromNsEligibleList() {
        List<String> discovered = List.of("clicks.example.com", "plain.example.com");
        Map<String, String> cnames = Map.of("clicks.example.com", "d111111111111.cloudfront.net");

        List<String> eligible = SubdomainEnumModule.excludeCnamedHosts(discovered, cnames);

        assertThat(eligible).containsExactly("plain.example.com");
    }

    @Test
    void noCnames_allHostnamesRemainEligible() {
        List<String> discovered = List.of("a.example.com", "b.example.com");

        List<String> eligible = SubdomainEnumModule.excludeCnamedHosts(discovered, Map.of());

        assertThat(eligible).containsExactlyInAnyOrder("a.example.com", "b.example.com");
    }

    @Test
    void everyHostnameCnamed_resultIsEmpty() {
        List<String> discovered = List.of("a.example.com", "b.example.com");
        Map<String, String> cnames = Map.of(
                "a.example.com", "target-a.example.net",
                "b.example.com", "target-b.example.net");

        List<String> eligible = SubdomainEnumModule.excludeCnamedHosts(discovered, cnames);

        assertThat(eligible).isEmpty();
    }

    @Test
    void emptyDiscoveredList_returnsEmpty() {
        assertThat(SubdomainEnumModule.excludeCnamedHosts(List.of(), Map.of())).isEmpty();
    }

    // ---- execute(): per-host resolution status and failed sources --------------------------------

    private static SubdomainSource source(String name, List<String> hosts) {
        return new SubdomainSource() {
            @Override
            public List<String> discover(String rootDomain) {
                return hosts;
            }

            @Override
            public String sourceName() {
                return name;
            }
        };
    }

    private static SubdomainSource failingSource(String name) {
        return new SubdomainSource() {
            @Override
            public List<String> discover(String rootDomain) throws Exception {
                throw new java.io.IOException(name + " returned HTTP 502");
            }

            @Override
            public String sourceName() {
                return name;
            }
        };
    }

    private static final ScanContext CONTEXT = new ScanContext(UUID.randomUUID(), "example.com", List.of(), Map.of());

    @SuppressWarnings("unchecked")
    private static Map<String, Map<String, Object>> entriesByHost(ModuleResult result) {
        Map<String, Map<String, Object>> byHost = new java.util.HashMap<>();
        for (Object o : (List<Object>) result.rawMetadata().get("subdomains")) {
            Map<String, Object> entry = (Map<String, Object>) o;
            byHost.put((String) entry.get("hostname"), entry);
        }
        return byHost;
    }

    @Test
    void eachEntryCarriesItsResolutionStatus_unknownIsNotNotResolving() throws Exception {
        FakeDns dns = new FakeDns().a("live.example.com", "192.0.2.1").fail("flaky.example.com");
        SubdomainEnumModule module = new SubdomainEnumModule(
                List.of(source("CRTSH", List.of("live.example.com", "flaky.example.com", "gone.example.com"))),
                new SubdomainDnsResolver(dns));

        ModuleResult result = module.execute(CONTEXT);

        Map<String, Map<String, Object>> entries = entriesByHost(result);
        assertThat(entries.get("live.example.com")).containsEntry("resolution", "RESOLVED")
                .containsEntry("ipAddresses", List.of("192.0.2.1"));
        assertThat(entries.get("flaky.example.com")).containsEntry("resolution", "UNKNOWN")
                .containsEntry("ipAddresses", List.of());
        assertThat(entries.get("gone.example.com")).containsEntry("resolution", "NOT_RESOLVING");
        assertThat(result.rawMetadata()).containsEntry("dnsUnknownHosts", 1);
    }

    @Test
    void aFailedSourceIsNamed_soItsHostsAreNotReadAsGone() throws Exception {
        SubdomainEnumModule module = new SubdomainEnumModule(
                List.of(failingSource("CRTSH"), source("SUBFINDER", List.of("a.example.com"))),
                new SubdomainDnsResolver(new FakeDns().a("a.example.com", "192.0.2.2")));

        ModuleResult result = module.execute(CONTEXT);

        assertThat(result.rawMetadata()).containsEntry("failedSources", List.of("CRTSH"));
        assertThat(entriesByHost(result)).containsOnlyKeys("a.example.com");
    }

    @Test
    void noFailedSources_noKey() throws Exception {
        SubdomainEnumModule module = new SubdomainEnumModule(
                List.of(source("SUBFINDER", List.of())), new SubdomainDnsResolver(new FakeDns()));

        assertThat(module.execute(CONTEXT).rawMetadata()).doesNotContainKey("failedSources");
    }

    @Test
    void everySourceFailed_failsTheJob_ratherThanReportingAnEmptyEstate() {
        SubdomainEnumModule module = new SubdomainEnumModule(
                List.of(failingSource("CRTSH"), failingSource("SUBFINDER")), new SubdomainDnsResolver(new FakeDns()));

        assertThatThrownBy(() -> module.execute(CONTEXT)).isInstanceOf(ScanModuleException.class);
    }
}
