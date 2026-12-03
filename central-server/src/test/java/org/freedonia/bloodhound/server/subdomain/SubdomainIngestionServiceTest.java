package org.freedonia.bloodhound.server.subdomain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.freedonia.bloodhound.server.findings.FindingPayload;
import org.freedonia.bloodhound.server.findings.FindingReconciler;
import org.freedonia.bloodhound.server.findings.OpenFindingKey;
import org.freedonia.bloodhound.server.findings.ReconciliationPlan;
import org.junit.jupiter.api.Test;

class SubdomainIngestionServiceTest {

    private final SubdomainRepository repository = mock(SubdomainRepository.class);
    private final SubdomainIngestionService service = new SubdomainIngestionService(repository);
    private final UUID targetId = UUID.randomUUID();

    @Test
    void newHostnameSynthesizesNewSubdomainFinding() {
        when(repository.findHostnames(targetId)).thenReturn(Set.of());

        List<FindingPayload> findings = service.ingestAndSynthesizeFindings(
                targetId,
                Map.of("subdomains", List.of(Map.of(
                        "hostname", "new.example.com",
                        "ipAddresses", List.of("1.2.3.4"),
                        "source", "CRTSH"))),
                List.of());

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).ruleId()).isEqualTo("SUBDOMAIN_NEW_UNEXPECTED");
        verify(repository).upsert(eq(targetId), eq("new.example.com"), eq("CRTSH"), any(), isNull(), eq(true));
    }

    @Test
    void alreadyKnownHostnameStillResolving_synthesizesNoNewFinding() {
        when(repository.findHostnames(targetId)).thenReturn(Set.of("known.example.com"));
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of("known.example.com"));

        List<FindingPayload> findings = service.ingestAndSynthesizeFindings(
                targetId,
                Map.of("subdomains", List.of(Map.of(
                        "hostname", "known.example.com",
                        "ipAddresses", List.of("5.6.7.8"),
                        "source", "SUBFINDER"))),
                List.of());

        assertThat(findings).isEmpty();
        verify(repository).upsert(eq(targetId), eq("known.example.com"), eq("SUBFINDER"), any(), isNull(), eq(true));
    }

    @Test
    void alreadyKnownHostnameNoLongerResolving_synthesizesStaleFinding() {
        when(repository.findHostnames(targetId)).thenReturn(Set.of("known.example.com"));
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of("known.example.com"));

        List<FindingPayload> findings = service.ingestAndSynthesizeFindings(
                targetId,
                Map.of("subdomains", List.of(Map.of(
                        "hostname", "known.example.com",
                        "ipAddresses", List.of(),
                        "source", "SUBFINDER"))),
                List.of());

        assertThat(findings).hasSize(1);
        FindingPayload finding = findings.get(0);
        assertThat(finding.ruleId()).isEqualTo("SUBDOMAIN_STALE_NOT_RESOLVING");
        assertThat(finding.severity()).isEqualTo("LOW");
        assertThat(finding.affectedAsset()).isEqualTo("known.example.com");
    }

    /**
     * A first-time discovery with no address is neither stale (never known live) nor "new
     * surface" (nothing is listening) - it's inventoried, silently. 78,000 of this rule's
     * 102,000 historical findings were this case.
     */
    @Test
    void newHostnameNotResolving_isInventoriedButNotAFinding() {
        when(repository.findHostnames(targetId)).thenReturn(Set.of());

        List<FindingPayload> findings = service.ingestAndSynthesizeFindings(
                targetId,
                Map.of("subdomains", List.of(Map.of(
                        "hostname", "brandnew.example.com",
                        "ipAddresses", List.of(),
                        "source", "CRTSH"))),
                List.of());

        assertThat(findings).isEmpty();
        verify(repository).upsert(eq(targetId), eq("brandnew.example.com"), eq("CRTSH"), any(), isNull(), eq(true));
    }

    /** A long-tracked CT artifact that comes to life IS new surface, even though it's been in the table for months. */
    @Test
    void knownDormantHostnameResolvingForTheFirstTime_isNew() {
        when(repository.findHostnames(targetId)).thenReturn(Set.of("dormant.example.com"));
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of());

        List<FindingPayload> findings = service.ingestAndSynthesizeFindings(
                targetId,
                Map.of("subdomains", List.of(Map.of(
                        "hostname", "dormant.example.com",
                        "ipAddresses", List.of("203.0.113.9"),
                        "source", "CRTSH"))),
                List.of());

        assertThat(findings).extracting(FindingPayload::ruleId).containsExactly("SUBDOMAIN_NEW_UNEXPECTED");
    }

    /**
     * Dangling-CNAME/cloud-bucket/NS-takeover confirmation used to be synthesized here from
     * rawMetadata flags SUBDOMAIN_ENUM no longer reports - see SubdomainIngestionService's own
     * javadoc. {@code upsert}'s dangling-CNAME-target argument is therefore always null now,
     * regardless of what a discovered subdomain's entry carries; the tests above (e.g.
     * {@code newHostnameSynthesizesNewSubdomainFinding}) already assert that via {@code isNull()}.
     *
     * <p>The 41,000-finding case below: a hostname that is in the table only because a CT log
     * once mentioned it, and has never resolved, is not "no longer resolving" - it never was.
     */
    @Test
    void knownButNeverResolvedHostname_isNotStale() {
        when(repository.findHostnames(targetId)).thenReturn(Set.of("ct-artifact.example.com"));
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of());

        List<FindingPayload> findings = service.ingestAndSynthesizeFindings(
                targetId,
                Map.of("subdomains", List.of(Map.of(
                        "hostname", "ct-artifact.example.com", "ipAddresses", List.of(), "source", "CRTSH"))),
                List.of());

        assertThat(findings).isEmpty();
        verify(repository).upsert(eq(targetId), eq("ct-artifact.example.com"), eq("CRTSH"), any(), isNull(), eq(true));
    }

    /** Every previously-resolving host dark in one run is the resolver, not the estate: no findings, liveness untouched. */
    @Test
    void everyPreviouslyResolvingHostDarkAtOnce_isTreatedAsResolverOutage() {
        Set<String> hosts = new java.util.HashSet<>();
        List<Map<String, Object>> entries = new java.util.ArrayList<>();
        for (int i = 0; i < SubdomainIngestionService.RESOLVER_OUTAGE_MIN_HOSTS; i++) {
            String h = "h" + i + ".example.com";
            hosts.add(h);
            entries.add(Map.of("hostname", h, "ipAddresses", List.of(), "source", "SUBFINDER"));
        }
        when(repository.findHostnames(targetId)).thenReturn(hosts);
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(hosts);

        List<FindingPayload> findings =
                service.ingestAndSynthesizeFindings(targetId, Map.of("subdomains", entries), List.of());

        assertThat(findings).isEmpty();
        verify(repository).upsert(eq(targetId), eq("h0.example.com"), eq("SUBFINDER"), any(), isNull(), eq(false));
    }

    /** One host resolving is enough to prove DNS works - the rest going dark is then a real (if large) decommission. */
    @Test
    void oneHostStillResolving_meansTheRestAreGenuinelyStale() {
        Set<String> hosts = new java.util.HashSet<>();
        List<Map<String, Object>> entries = new java.util.ArrayList<>();
        for (int i = 0; i < SubdomainIngestionService.RESOLVER_OUTAGE_MIN_HOSTS; i++) {
            String h = "h" + i + ".example.com";
            hosts.add(h);
            entries.add(Map.of("hostname", h, "ipAddresses", i == 0 ? List.of("203.0.113.5") : List.of(), "source", "SUBFINDER"));
        }
        when(repository.findHostnames(targetId)).thenReturn(hosts);
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(hosts);

        List<FindingPayload> findings =
                service.ingestAndSynthesizeFindings(targetId, Map.of("subdomains", entries), List.of());

        assertThat(findings).hasSize(SubdomainIngestionService.RESOLVER_OUTAGE_MIN_HOSTS - 1);
        assertThat(findings).allMatch(f -> f.ruleId().equals("SUBDOMAIN_STALE_NOT_RESOLVING"));
    }

    /** Below the floor there isn't enough signal to call an outage - a tiny estate going dark is reported as seen. */
    @Test
    void fewHostsAllDark_isBelowTheOutageFloorAndReportedNormally() {
        when(repository.findHostnames(targetId)).thenReturn(Set.of("a.example.com", "b.example.com"));
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of("a.example.com", "b.example.com"));

        List<FindingPayload> findings = service.ingestAndSynthesizeFindings(
                targetId,
                Map.of("subdomains", List.of(
                        Map.of("hostname", "a.example.com", "ipAddresses", List.of(), "source", "SUBFINDER"),
                        Map.of("hostname", "b.example.com", "ipAddresses", List.of(), "source", "SUBFINDER"))),
                List.of());

        assertThat(findings).hasSize(2);
    }

    // ---- tri-state resolution: UNKNOWN (no DNS answer) is not "no longer resolving" -------------

    private static Map<String, Object> entry(String host, String resolution, List<String> ips, String source) {
        return Map.of("hostname", host, "ipAddresses", ips, "resolution", resolution, "source", source);
    }

    /** What the reconciler does with this run's output for one open STALE finding on {@code host}. */
    private static ReconciliationPlan reconcileOpenStale(UUID openId, String host, SubdomainIngestionService.Ingestion ingestion) {
        return FindingReconciler.reconcile(
                List.of(new OpenFindingKey(openId, "SUBDOMAIN_STALE_NOT_RESOLVING", host)),
                ingestion.findings(),
                null,
                ingestion.unevaluatedRules(),
                ingestion.unevaluatedRulesByHost());
    }

    @Test
    void unknownResolutionOnAPreviouslyLiveHost_raisesNoStale_andKeepsTheOpenOneOpen() {
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of("app.example.com"));

        SubdomainIngestionService.Ingestion ingestion = service.ingest(
                targetId,
                Map.of("subdomains", List.of(entry("app.example.com", "UNKNOWN", List.of(), "CRTSH"))),
                List.of());

        assertThat(ingestion.findings()).isEmpty();
        assertThat(ingestion.unevaluatedRulesByHost())
                .containsEntry("app.example.com", Set.of("SUBDOMAIN_STALE_NOT_RESOLVING"));
        UUID openId = UUID.randomUUID();
        assertThat(reconcileOpenStale(openId, "app.example.com", ingestion).toResolve()).isEmpty();
    }

    @Test
    void unknownResolution_leavesLivenessExactlyAsItWas() {
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of("app.example.com"));

        service.ingest(
                targetId,
                Map.of("subdomains", List.of(entry("app.example.com", "UNKNOWN", List.of(), "CRTSH"))),
                List.of());

        // trustResolution=false: is_active, last_resolved_at and the stored IPs are not touched,
        // so the host stays in the Tier 1/2 fan-out rather than dropping out on one bad lookup.
        verify(repository).upsert(eq(targetId), eq("app.example.com"), eq("CRTSH"), any(), isNull(), eq(false));
        verify(repository, never()).upsert(any(), eq("app.example.com"), any(), any(), any(), eq(true));
    }

    @Test
    void unknownResolutionOnANeverResolvedHost_isNotNew() {
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of());

        SubdomainIngestionService.Ingestion ingestion = service.ingest(
                targetId,
                Map.of("subdomains", List.of(entry("fresh.example.com", "UNKNOWN", List.of(), "CRTSH"))),
                List.of());

        assertThat(ingestion.findings()).isEmpty();
    }

    @Test
    void definitiveNotResolving_stillRaisesStale_andIsNotProtected() {
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of("old.example.com"));

        SubdomainIngestionService.Ingestion ingestion = service.ingest(
                targetId,
                Map.of("subdomains", List.of(entry("old.example.com", "NOT_RESOLVING", List.of(), "CRTSH"))),
                List.of());

        assertThat(ingestion.findings()).extracting(FindingPayload::ruleId).containsExactly("SUBDOMAIN_STALE_NOT_RESOLVING");
        assertThat(ingestion.unevaluatedRulesByHost()).isEmpty();
        verify(repository).upsert(eq(targetId), eq("old.example.com"), eq("CRTSH"), any(), isNull(), eq(true));
    }

    @Test
    void definitivelyResolvingAgain_resolvesTheOpenStaleFinding() {
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of("old.example.com"));

        SubdomainIngestionService.Ingestion ingestion = service.ingest(
                targetId,
                Map.of("subdomains", List.of(entry("old.example.com", "RESOLVED", List.of("203.0.113.4"), "CRTSH"))),
                List.of());

        UUID openId = UUID.randomUUID();
        assertThat(reconcileOpenStale(openId, "old.example.com", ingestion).toResolve()).containsExactly(openId);
    }

    /** Ten failed lookups are ten UNKNOWN hosts, handled per host - not an outage of definitive answers. */
    @Test
    void unknownHostsDoNotCountTowardsTheOutageGuard() {
        Set<String> hosts = new java.util.HashSet<>();
        List<Map<String, Object>> entries = new java.util.ArrayList<>();
        for (int i = 0; i < SubdomainIngestionService.RESOLVER_OUTAGE_MIN_HOSTS; i++) {
            String h = "h" + i + ".example.com";
            hosts.add(h);
            entries.add(entry(h, "UNKNOWN", List.of(), "SUBFINDER"));
        }
        entries.add(entry("gone.example.com", "NOT_RESOLVING", List.of(), "SUBFINDER"));
        hosts.add("gone.example.com");
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(hosts);

        SubdomainIngestionService.Ingestion ingestion = service.ingest(targetId, Map.of("subdomains", entries), List.of());

        assertThat(ingestion.unevaluatedRules()).isEmpty();
        assertThat(ingestion.findings()).extracting(FindingPayload::affectedAsset).containsExactly("gone.example.com");
        assertThat(ingestion.unevaluatedRulesByHost()).hasSize(SubdomainIngestionService.RESOLVER_OUTAGE_MIN_HOSTS);
    }

    /**
     * The outage guard used to stop raising STALE but let the reconciler resolve every STALE
     * finding already open - and the next healthy run re-created them all.
     */
    @Test
    void resolverOutage_keepsEveryOpenStaleFindingOpen() {
        Set<String> hosts = new java.util.HashSet<>();
        List<Map<String, Object>> entries = new java.util.ArrayList<>();
        for (int i = 0; i < SubdomainIngestionService.RESOLVER_OUTAGE_MIN_HOSTS; i++) {
            String h = "h" + i + ".example.com";
            hosts.add(h);
            entries.add(entry(h, "NOT_RESOLVING", List.of(), "SUBFINDER"));
        }
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(hosts);

        SubdomainIngestionService.Ingestion ingestion = service.ingest(targetId, Map.of("subdomains", entries), List.of());

        assertThat(ingestion.unevaluatedRules()).containsExactly("SUBDOMAIN_STALE_NOT_RESOLVING");
        UUID openId = UUID.randomUUID();
        assertThat(reconcileOpenStale(openId, "h3.example.com", ingestion).toResolve()).isEmpty();
    }

    // ---- a failed discovery source must not shrink the known set --------------------------------

    @Test
    void hostOnlyAFailedSourceKnew_keepsItsOpenStaleFinding() {
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of("ct-only.example.com", "both.example.com"));
        when(repository.findSourcesOfEverResolved(targetId))
                .thenReturn(Map.of("ct-only.example.com", "CRTSH", "both.example.com", "CRTSH,SUBFINDER"));

        // crt.sh failed this run; subfinder rediscovered only one of the two hosts.
        SubdomainIngestionService.Ingestion ingestion = service.ingest(
                targetId,
                Map.of(
                        "subdomains", List.of(entry("other.example.com", "RESOLVED", List.of("203.0.113.8"), "SUBFINDER")),
                        "failedSources", List.of("CRTSH")),
                List.of());

        assertThat(ingestion.unevaluatedRulesByHost())
                .containsEntry("ct-only.example.com", Set.of("SUBDOMAIN_STALE_NOT_RESOLVING"))
                .containsEntry("both.example.com", Set.of("SUBDOMAIN_STALE_NOT_RESOLVING"));
        UUID openId = UUID.randomUUID();
        assertThat(reconcileOpenStale(openId, "ct-only.example.com", ingestion).toResolve()).isEmpty();
    }

    @Test
    void hostMissingWhileAllItsSourcesSucceeded_isGenuinelyGone_andItsStaleResolves() {
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of("sf-only.example.com"));
        when(repository.findSourcesOfEverResolved(targetId)).thenReturn(Map.of("sf-only.example.com", "SUBFINDER"));

        SubdomainIngestionService.Ingestion ingestion = service.ingest(
                targetId,
                Map.of("subdomains", List.of(), "failedSources", List.of("CRTSH")),
                List.of());

        assertThat(ingestion.unevaluatedRulesByHost()).isEmpty();
        UUID openId = UUID.randomUUID();
        assertThat(reconcileOpenStale(openId, "sf-only.example.com", ingestion).toResolve()).containsExactly(openId);
    }

    @Test
    void noFailedSources_neverLooksUpProvenance() {
        when(repository.findHostnamesEverResolved(targetId)).thenReturn(Set.of());

        service.ingest(targetId, Map.of("subdomains", List.of()), List.of());

        verify(repository, never()).findSourcesOfEverResolved(any());
    }
}
