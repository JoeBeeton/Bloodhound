package org.freedonia.bloodhound.worker.modules.subdomain;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.BiFunction;
import java.util.function.Function;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.freedonia.bloodhound.worker.modules.common.FakeDns;
import org.junit.jupiter.api.Test;

/**
 * The takeover rules are "reconfirmed every run or resolved", so a run that could not look must
 * say so (UnevaluatedRules) instead of reporting nothing - otherwise one SERVFAIL or fetch timeout
 * resolves an open CRITICAL finding that the next run re-creates. Fake resolver and fake fetches
 * throughout; nothing here touches the network.
 */
class SubdomainTakeoverCheckModuleTest {

    private static final String HOST = "shop.example.com";

    private final FakeDns dns = new FakeDns();

    private ModuleResult run(
            Function<String, String> pageFetch,
            Function<String, CloudBucketChecker.CappedResponse> bucketFetch,
            BiFunction<String, String, Boolean> nsProbe) throws Exception {
        SubdomainTakeoverCheckModule module = new SubdomainTakeoverCheckModule(
                new SubdomainDnsResolver(dns),
                new DanglingCnameChecker(pageFetch),
                new CloudBucketChecker(bucketFetch),
                new NsTakeoverChecker(nsProbe));
        return module.execute(new ScanContext(UUID.randomUUID(), "example.com", List.of(), Map.of("host", HOST)));
    }

    private ModuleResult runWithNoNetworkExpected() throws Exception {
        return run(
                host -> {
                    throw new AssertionError("no page fetch expected");
                },
                url -> {
                    throw new AssertionError("no bucket fetch expected");
                },
                (host, ns) -> {
                    throw new AssertionError("no nameserver probe expected");
                });
    }

    private static List<String> ruleIds(ModuleResult result) {
        return result.findings().stream().map(RawFinding::ruleId).toList();
    }

    @Test
    void cnameLookupFailed_reportsNothing_andAllThreeRulesUnevaluated() throws Exception {
        dns.fail(HOST);

        ModuleResult result = runWithNoNetworkExpected();

        assertThat(result.findings()).isEmpty();
        assertThat(UnevaluatedRules.from(result.rawMetadata())).containsExactlyInAnyOrder(
                "SUBDOMAIN_DANGLING_CNAME", "EXPOSURE_CLOUD_BUCKET_PUBLIC_LISTING", "SUBDOMAIN_NS_DELEGATION_TAKEOVER");
    }

    @Test
    void definitivelyNoCnameAndNoDelegation_isAFullyEvaluatedClean() throws Exception {
        dns.a(HOST, "192.0.2.5");

        ModuleResult result = runWithNoNetworkExpected();

        assertThat(result.findings()).isEmpty();
        assertThat(UnevaluatedRules.from(result.rawMetadata())).isEmpty();
    }

    @Test
    void nsLookupFailed_onlyTheNsRuleIsUnevaluated() throws Exception {
        dns.a(HOST, "192.0.2.5").fail(HOST, org.xbill.DNS.Type.NS);

        ModuleResult result = runWithNoNetworkExpected();

        assertThat(UnevaluatedRules.from(result.rawMetadata())).containsExactly("SUBDOMAIN_NS_DELEGATION_TAKEOVER");
    }

    @Test
    void danglingConfirmationFetchGotNoResponse_unevaluated_notResolved() throws Exception {
        dns.cname(HOST, "example-shop.github.io");

        ModuleResult result = run(host -> null, url -> null, (h, ns) -> true);

        assertThat(result.findings()).isEmpty();
        assertThat(UnevaluatedRules.from(result.rawMetadata())).containsExactly("SUBDOMAIN_DANGLING_CNAME");
    }

    @Test
    void danglingConfirmed_stillReported() throws Exception {
        dns.cname(HOST, "example-shop.github.io");

        ModuleResult result = run(host -> "<h1>There isn't a GitHub Pages site here.</h1>", url -> null, (h, ns) -> true);

        assertThat(ruleIds(result)).containsExactly("SUBDOMAIN_DANGLING_CNAME");
        assertThat(UnevaluatedRules.from(result.rawMetadata())).isEmpty();
    }

    @Test
    void danglingCheckAnsweredClaimed_isAnEvaluatedNegative() throws Exception {
        dns.cname(HOST, "example-shop.github.io");

        ModuleResult result = run(host -> "<html>a real site</html>", url -> null, (h, ns) -> true);

        assertThat(result.findings()).isEmpty();
        assertThat(UnevaluatedRules.from(result.rawMetadata())).isEmpty();
    }

    @Test
    void bucketListingFetchGotNoResponse_unevaluated() throws Exception {
        dns.cname(HOST, "example-assets.s3.amazonaws.com");

        // The S3 CNAME also matches the dangling-CNAME provider list; that page answers fine.
        ModuleResult result = run(host -> "<html>ok</html>", url -> null, (h, ns) -> true);

        assertThat(result.findings()).isEmpty();
        assertThat(UnevaluatedRules.from(result.rawMetadata())).containsExactly("EXPOSURE_CLOUD_BUCKET_PUBLIC_LISTING");
    }

    @Test
    void bucketListable_stillReported() throws Exception {
        dns.cname(HOST, "example-assets.s3.amazonaws.com");

        ModuleResult result = run(
                host -> "<html>ok</html>",
                url -> new CloudBucketChecker.CappedResponse(200, "<ListBucketResult><Contents/></ListBucketResult>"),
                (h, ns) -> true);

        assertThat(ruleIds(result)).containsExactly("EXPOSURE_CLOUD_BUCKET_PUBLIC_LISTING");
        assertThat(UnevaluatedRules.from(result.rawMetadata())).isEmpty();
    }

    @Test
    void delegatedNameserverDidNotAnswer_unevaluated_notHealthy() throws Exception {
        dns.ns(HOST, "ns-101.awsdns-12.com");

        ModuleResult result = run(host -> null, url -> null, (h, ns) -> null);

        assertThat(result.findings()).isEmpty();
        assertThat(UnevaluatedRules.from(result.rawMetadata())).containsExactly("SUBDOMAIN_NS_DELEGATION_TAKEOVER");
    }

    @Test
    void delegatedNameserverRefused_isAConfirmedTakeover() throws Exception {
        dns.ns(HOST, "ns-101.awsdns-12.com");

        ModuleResult result = run(host -> null, url -> null, (h, ns) -> false);

        assertThat(ruleIds(result)).containsExactly("SUBDOMAIN_NS_DELEGATION_TAKEOVER");
        assertThat(UnevaluatedRules.from(result.rawMetadata())).isEmpty();
    }

    @Test
    void delegatedNameserverAnsweredAuthoritatively_isAnEvaluatedNegative() throws Exception {
        dns.ns(HOST, "ns-101.awsdns-12.com");

        ModuleResult result = run(host -> null, url -> null, (h, ns) -> true);

        assertThat(result.findings()).isEmpty();
        assertThat(UnevaluatedRules.from(result.rawMetadata())).isEmpty();
    }
}
