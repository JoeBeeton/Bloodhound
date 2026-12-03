package org.freedonia.bloodhound.worker.modules.subdomain;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import org.freedonia.bloodhound.worker.modules.common.FakeDns;
import org.freedonia.bloodhound.worker.modules.subdomain.SubdomainDnsResolver.HostAnswer;
import org.freedonia.bloodhound.worker.modules.subdomain.SubdomainDnsResolver.Status;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.Type;

/**
 * The per-host tri-state every subdomain/typosquat/takeover decision is built on: a lookup that
 * got no answer must come back UNKNOWN, never as an empty "does not resolve" - see the class
 * javadoc for the flapping that conflation caused. Driven by a fake resolver, no network.
 */
class SubdomainDnsResolverTest {

    private final FakeDns dns = new FakeDns();
    private final SubdomainDnsResolver resolver = new SubdomainDnsResolver(dns);

    private HostAnswer<List<String>> addresses(String host) {
        return resolver.resolveAddresses(List.of(host)).get(host);
    }

    @Test
    void addressRecords_areFound() {
        dns.a("app.example.com", "192.0.2.10").aaaa("app.example.com", "2001:db8::10");

        HostAnswer<List<String>> answer = addresses("app.example.com");

        assertThat(answer.status()).isEqualTo(Status.FOUND);
        assertThat(answer.value()).containsExactly("192.0.2.10", "2001:db8:0:0:0:0:0:10");
    }

    @Test
    void nxdomain_isDefinitivelyAbsent() {
        assertThat(addresses("gone.example.com").status()).isEqualTo(Status.ABSENT);
    }

    @Test
    void nodataOnBothFamilies_isDefinitivelyAbsent() {
        dns.exists("mail-only.example.com");

        assertThat(addresses("mail-only.example.com").status()).isEqualTo(Status.ABSENT);
    }

    @Test
    void servfailOnBothFamilies_isUnknown_notAbsent() {
        dns.fail("flaky.example.com");

        assertThat(addresses("flaky.example.com").status()).isEqualTo(Status.UNKNOWN);
    }

    /** NODATA is per type: no A says nothing about AAAA, so a failed AAAA leaves the host unknown. */
    @Test
    void aNodataButAaaaFailed_isUnknown() {
        dns.exists("half.example.com").fail("half.example.com", Type.AAAA);

        assertThat(addresses("half.example.com").status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void oneFamilyAnsweringIsEnoughToBeLive_evenIfTheOtherFailed() {
        dns.a("v4.example.com", "192.0.2.20").fail("v4.example.com", Type.AAAA);

        assertThat(addresses("v4.example.com").value()).containsExactly("192.0.2.20");
    }

    @Test
    void lookupThatThrows_isUnknown() {
        SubdomainDnsResolver throwing = new SubdomainDnsResolver((name, type) -> {
            throw new IllegalStateException("resolver blew up");
        });

        assertThat(throwing.resolveAddresses(List.of("x.example.com")).get("x.example.com").status())
                .isEqualTo(Status.UNKNOWN);
    }

    @Test
    void resolveAll_flattensAbsentAndUnknownToEmpty_forBestEffortCallersOnly() {
        dns.a("live.example.com", "192.0.2.30").fail("flaky.example.com");

        Map<String, List<String>> all = resolver.resolveAll(List.of("live.example.com", "flaky.example.com", "gone.example.com"));

        assertThat(all).containsEntry("live.example.com", List.of("192.0.2.30"))
                .containsEntry("flaky.example.com", List.of())
                .containsEntry("gone.example.com", List.of());
    }

    @Test
    void cname_foundAbsentUnknown() {
        dns.cname("www.example.com", "example.github.io").a("plain.example.com", "192.0.2.1").fail("flaky.example.com");

        Map<String, HostAnswer<String>> cnames =
                resolver.lookupCnames(List.of("www.example.com", "plain.example.com", "flaky.example.com"));

        assertThat(cnames.get("www.example.com").value()).isEqualTo("example.github.io");
        assertThat(cnames.get("plain.example.com").status()).isEqualTo(Status.ABSENT);
        assertThat(cnames.get("flaky.example.com").status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void nameServers_failedLookupIsUnknown_notNoDelegation() {
        dns.ns("delegated.example.com", "ns-1.awsdns-01.com").fail("flaky.example.com");

        Map<String, HostAnswer<List<String>>> ns = resolver.lookupNameServers(List.of("delegated.example.com", "flaky.example.com"));

        assertThat(ns.get("delegated.example.com").value()).containsExactly("ns-1.awsdns-01.com");
        assertThat(ns.get("flaky.example.com").status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void nullMx_isDroppedFromTheTargets() {
        dns.mx("parked.example.com", ".").mx("mailing.example.com", "mx1.example.net");

        Map<String, HostAnswer<List<String>>> mx = resolver.lookupMxHosts(List.of("parked.example.com", "mailing.example.com"));

        assertThat(mx.get("parked.example.com").status()).isEqualTo(Status.FOUND);
        assertThat(mx.get("parked.example.com").value()).isEmpty();
        assertThat(mx.get("mailing.example.com").value()).containsExactly("mx1.example.net");
    }
}
