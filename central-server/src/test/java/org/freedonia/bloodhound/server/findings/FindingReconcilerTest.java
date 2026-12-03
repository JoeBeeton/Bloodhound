package org.freedonia.bloodhound.server.findings;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class FindingReconcilerTest {

    private static FindingPayload payload(String ruleId, String asset) {
        return new FindingPayload(ruleId, "HIGH", "DNS", "title", "description", asset, Map.of());
    }

    @Test
    void emptyOpenAndEmptyReported_producesNothing() {
        ReconciliationPlan plan = FindingReconciler.reconcile(List.of(), List.of());
        assertThat(plan.toInsert()).isEmpty();
        assertThat(plan.toTouch()).isEmpty();
        assertThat(plan.toResolve()).isEmpty();
    }

    @Test
    void noExistingOpenFindings_allReportedAreNew() {
        List<FindingPayload> reported = List.of(payload("DNS_SPF_MISSING", "example.com"), payload("DNS_CAA_MISSING", "example.com"));
        ReconciliationPlan plan = FindingReconciler.reconcile(List.of(), reported);
        assertThat(plan.toInsert()).containsExactlyElementsOf(reported);
        assertThat(plan.toTouch()).isEmpty();
        assertThat(plan.toResolve()).isEmpty();
    }

    @Test
    void allExistingFindingsReproduced_noDuplicatesNoResolutions() {
        UUID existingId = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(new OpenFindingKey(existingId, "DNS_SPF_MISSING", "example.com"));
        List<FindingPayload> reported = List.of(payload("DNS_SPF_MISSING", "example.com"));

        ReconciliationPlan plan = FindingReconciler.reconcile(open, reported);

        assertThat(plan.toInsert()).isEmpty();
        assertThat(plan.toTouch()).containsExactly(existingId);
        assertThat(plan.toResolve()).isEmpty();
    }

    @Test
    void reproducedFinding_carriesThisRunsPayload_soARegradeReachesTheExistingRow() {
        UUID existingId = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(new OpenFindingKey(existingId, "BRAND_TYPOSQUAT_HOSTING_LIVE_SITE", "examp1e.com"));
        FindingPayload regraded = new FindingPayload(
                "BRAND_TYPOSQUAT_HOSTING_LIVE_SITE", "HIGH", "BRAND", "title", "description", "examp1e.com", Map.of("k", "v"));

        ReconciliationPlan plan = FindingReconciler.reconcile(open, List.of(regraded));

        assertThat(plan.reproducedPayloads()).containsExactly(Map.entry(existingId, regraded));
    }

    @Test
    void previouslyOpenFindingNotReproduced_getsResolved() {
        UUID staleId = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(
                new OpenFindingKey(staleId, "DNS_SPF_MISSING", "example.com"),
                new OpenFindingKey(UUID.randomUUID(), "DNS_CAA_MISSING", "example.com"));
        // Only the CAA finding reproduces this run; SPF is now fixed.
        List<FindingPayload> reported = List.of(payload("DNS_CAA_MISSING", "example.com"));

        ReconciliationPlan plan = FindingReconciler.reconcile(open, reported);

        assertThat(plan.toResolve()).containsExactly(staleId);
        assertThat(plan.toTouch()).hasSize(1);
        assertThat(plan.toInsert()).isEmpty();
    }

    @Test
    void findingNotCurrentlyOpen_reappearing_isTreatedAsFreshNotReopened() {
        // A RESOLVED finding is, by construction, absent from "currentlyOpen"
        // (the repository only fetches status='OPEN' rows) - so when it's
        // reported again, reconcile() has no way to know it existed before
        // and correctly plans a brand-new insert rather than a "reopen".
        List<FindingPayload> reported = List.of(payload("DNS_SPF_MISSING", "example.com"));
        ReconciliationPlan plan = FindingReconciler.reconcile(List.of(), reported);

        assertThat(plan.toInsert()).containsExactly(reported.get(0));
        assertThat(plan.toTouch()).isEmpty();
    }

    @Test
    void reportedBatchContainsTheSameKeyTwice_producesOneInsertNotTwo() {
        // Real bug, caught live: DOCUMENT_METADATA fans out over a target's root plus every
        // known subdomain, and when the same document is linked from more than one of them,
        // each host's scan independently produces an identical finding - all landing in one
        // `reported` list for a single ingest() call. Three duplicates reported must still
        // become exactly one inserted row.
        List<FindingPayload> reported = List.of(
                payload("EXPOSURE_DOCUMENT_METADATA_AUTHOR_INFO", "https://example.com/report.pdf"),
                payload("EXPOSURE_DOCUMENT_METADATA_AUTHOR_INFO", "https://example.com/report.pdf"),
                payload("EXPOSURE_DOCUMENT_METADATA_AUTHOR_INFO", "https://example.com/report.pdf"));

        ReconciliationPlan plan = FindingReconciler.reconcile(List.of(), reported);

        assertThat(plan.toInsert()).hasSize(1);
        assertThat(plan.toInsert().get(0)).isEqualTo(reported.get(0));
    }

    @Test
    void reportedBatchContainsTheSameKeyTwice_andItsAlreadyOpen_touchesOnceNotTwice() {
        UUID existingId = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(new OpenFindingKey(existingId, "DNS_SPF_MISSING", "example.com"));
        List<FindingPayload> reported =
                List.of(payload("DNS_SPF_MISSING", "example.com"), payload("DNS_SPF_MISSING", "example.com"));

        ReconciliationPlan plan = FindingReconciler.reconcile(open, reported);

        assertThat(plan.toTouch()).containsExactly(existingId);
        assertThat(plan.toInsert()).isEmpty();
    }

    @Test
    void differentAffectedAssetsForSameRule_areIndependentFindings() {
        UUID cookieAId = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(new OpenFindingKey(cookieAId, "COOKIE_MISSING_SECURE_FLAG", "session_id"));
        List<FindingPayload> reported = List.of(
                payload("COOKIE_MISSING_SECURE_FLAG", "session_id"), payload("COOKIE_MISSING_SECURE_FLAG", "csrf_token"));

        ReconciliationPlan plan = FindingReconciler.reconcile(open, reported);

        assertThat(plan.toTouch()).containsExactly(cookieAId);
        assertThat(plan.toInsert()).extracting(FindingPayload::affectedAsset).containsExactly("csrf_token");
        assertThat(plan.toResolve()).isEmpty();
    }

    @Test
    void coveredHosts_onlyFindingsOnScannedHostsResolve_othersInTheBatchRotationAreLeftOpen() {
        // Prod shape: a Tier 1 header job covered a 40-host batch; verify.example.com wasn't in it.
        UUID onCovered = UUID.randomUUID();
        UUID onUncovered = UUID.randomUUID();
        UUID cookieOnUncovered = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(
                new OpenFindingKey(onCovered, "HEADER_COOP_MISSING", "api.example.com"),
                new OpenFindingKey(onUncovered, "HEADER_COOP_MISSING", "verify.example.com"),
                new OpenFindingKey(cookieOnUncovered, "COOKIE_MISSING_SECURE_FLAG", "verify.example.com: sid"));

        ReconciliationPlan plan = FindingReconciler.reconcile(
                open, List.of(), java.util.Set.of("example.com", "api.example.com"));

        assertThat(plan.toResolve()).containsExactly(onCovered);
    }

    @Test
    void coveredHosts_findingReproducedOnAnUncoveredHost_isTouchedNotInsertedTwice() {
        UUID existing = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(new OpenFindingKey(existing, "TLS_NO_HSTS", "verify.example.com"));

        ReconciliationPlan plan = FindingReconciler.reconcile(
                open, List.of(payload("TLS_NO_HSTS", "verify.example.com")), java.util.Set.of("example.com"));

        assertThat(plan.toInsert()).isEmpty();
        assertThat(plan.toTouch()).containsExactly(existing);
    }

    @Test
    void nullCoveredHosts_wholeTargetReconciliation_unchanged() {
        UUID a = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(new OpenFindingKey(a, "HEADER_COOP_MISSING", "verify.example.com"));

        assertThat(FindingReconciler.reconcile(open, List.of(), null).toResolve()).containsExactly(a);
    }

    // Two genuinely different findings sharing one (rule, asset) key is an emitter bug - the
    // TECH_* correlation schedulers did exactly this, one finding per technology on a bare-host
    // asset, so every technology but the first vanished without a trace. The plan surfaces the
    // dropped payload so ResultIngestionService can warn about it.
    @Test
    void differentPayloadsSharingAKey_secondIsDroppedAndReportedAsACollision() {
        FindingPayload nginx = new FindingPayload(
                "TECH_KNOWN_CVE", "HIGH", "EXPOSURE", "Known CVE(s) in nginx 1.20.0", "d", "example.com", Map.of());
        FindingPayload php = new FindingPayload(
                "TECH_KNOWN_CVE", "HIGH", "EXPOSURE", "Known CVE(s) in PHP 7.4.3", "d", "example.com", Map.of());

        ReconciliationPlan plan = FindingReconciler.reconcile(List.of(), List.of(nginx, php));

        assertThat(plan.toInsert()).containsExactly(nginx);
        assertThat(plan.collisions()).containsExactly(php);
    }

    @Test
    void collisionAgainstAnOpenFinding_isReportedToo() {
        UUID existing = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(new OpenFindingKey(existing, "TECH_KNOWN_CVE", "example.com"));
        FindingPayload first = new FindingPayload("TECH_KNOWN_CVE", "HIGH", "EXPOSURE", "a", "d", "example.com", Map.of());
        FindingPayload second = new FindingPayload("TECH_KNOWN_CVE", "HIGH", "EXPOSURE", "b", "d", "example.com", Map.of());

        ReconciliationPlan plan = FindingReconciler.reconcile(open, List.of(first, second));

        assertThat(plan.reproducedPayloads()).containsExactly(Map.entry(existing, first));
        assertThat(plan.collisions()).containsExactly(second);
    }

    @Test
    void byteForByteDuplicates_areMergedSilently_notReportedAsCollisions() {
        // DOCUMENT_METADATA legitimately reports the same document once per host that links it;
        // those copies are identical and lose nothing when merged, so warning on them is noise.
        FindingPayload doc = payload("DOCUMENT_METADATA_AUTHOR", "https://example.com/a.pdf");

        ReconciliationPlan plan = FindingReconciler.reconcile(List.of(), List.of(doc, doc, doc));

        assertThat(plan.toInsert()).containsExactly(doc);
        assertThat(plan.collisions()).isEmpty();
    }

    /**
     * The flapping DNS_POSTURE used to cause: a real open DMARC-missing finding, then one run where
     * the _dmarc lookup got SERVFAIL. The module (correctly) does not re-report it - but without
     * protection that resolved it, and the next good run recreated it with a fresh first-seen date.
     */
    @Test
    void openFindingOfAnUnevaluatedRule_survivesTheRun() {
        UUID dmarcId = UUID.randomUUID();
        UUID caaId = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(
                new OpenFindingKey(dmarcId, "DNS_DMARC_MISSING", "_dmarc.example.com"),
                new OpenFindingKey(caaId, "DNS_CAA_MISSING", "example.com"));

        ReconciliationPlan plan =
                FindingReconciler.reconcile(open, List.of(), null, java.util.Set.of("DNS_DMARC_MISSING"));

        assertThat(plan.toResolve()).containsExactly(caaId);
        assertThat(plan.toInsert()).isEmpty();
    }

    /**
     * HTTP_HEADERS fans out over ~40 hosts; one answering 503 this run must keep only ITS header
     * and cookie findings open. The rule-wide list would also have pinned the same rule's stale
     * findings on every host the run did grade.
     */
    @Test
    void unevaluatedRuleOnOneHost_keepsThatHostsFindings_andResolvesTheSameRuleElsewhere() {
        UUID downCsp = UUID.randomUUID();
        UUID downCookie = UUID.randomUUID();
        UUID downCors = UUID.randomUUID();
        UUID upCsp = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(
                new OpenFindingKey(downCsp, "HEADER_CSP_MISSING", "api.example.com"),
                new OpenFindingKey(downCookie, "COOKIE_MISSING_SECURE_FLAG", "api.example.com: session"),
                new OpenFindingKey(downCors, "CORS_CREDENTIALED_ORIGIN_REFLECTION", "api.example.com"),
                new OpenFindingKey(upCsp, "HEADER_CSP_MISSING", "www.example.com"));

        ReconciliationPlan plan = FindingReconciler.reconcile(
                open,
                List.of(),
                java.util.Set.of("api.example.com", "www.example.com"),
                java.util.Set.of(),
                Map.of("api.example.com", java.util.Set.of("HEADER_CSP_MISSING", "COOKIE_MISSING_SECURE_FLAG")));

        // CORS was evaluated by its own probe, so it still resolves on the unevaluated host.
        assertThat(plan.toResolve()).containsExactlyInAnyOrder(downCors, upCsp);
    }

    /** Unevaluated can be partial: confirmed findings for the rule still land, unconfirmed open ones stay. */
    @Test
    void unevaluatedRule_stillInsertsAndTouchesWhatThisRunDidReport() {
        UUID confirmedId = UUID.randomUUID();
        UUID unconfirmedId = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(
                new OpenFindingKey(confirmedId, "DNS_MX_TO_DANGLING_HOST", "mx1.example.net"),
                new OpenFindingKey(unconfirmedId, "DNS_MX_TO_DANGLING_HOST", "mx2.example.net"));
        FindingPayload reproduced = payload("DNS_MX_TO_DANGLING_HOST", "mx1.example.net");
        FindingPayload fresh = payload("DNS_MX_TO_DANGLING_HOST", "mx3.example.net");

        ReconciliationPlan plan = FindingReconciler.reconcile(
                open, List.of(reproduced, fresh), null, java.util.Set.of("DNS_MX_TO_DANGLING_HOST"));

        assertThat(plan.toTouch()).containsExactly(confirmedId);
        assertThat(plan.toInsert()).containsExactly(fresh);
        assertThat(plan.toResolve()).isEmpty();
    }

    /**
     * A per-host ZAP finding (ZapAlertMapper folds a site-wide header alert into one finding per
     * host; V129 rewrites the oldest open per-URL row to that key) is reproduced, not re-created;
     * a per-URL row V129 could not migrate resolves; one payload per key means no collision WARN.
     */
    @Test
    void aggregatedZapFinding_touchesTheMigratedRow_resolvesLeftoverPerUrlRows_withoutCollisions() {
        UUID migrated = UUID.randomUUID();
        UUID leftover = UUID.randomUUID();
        List<OpenFindingKey> open = List.of(
                new OpenFindingKey(migrated, "ZAP_ALERT_10055", "app.example.com"),
                new OpenFindingKey(leftover, "ZAP_ALERT_10055", "https://app.example.com/a"));
        FindingPayload aggregated = new FindingPayload("ZAP_ALERT_10055", "MEDIUM", "WEB_APP", "CSP: Wildcard Directive",
                "d", "app.example.com", Map.of("urls", List.of("https://app.example.com/", "https://app.example.com/a"),
                        "urlCount", 2));

        ReconciliationPlan plan = FindingReconciler.reconcile(open, List.of(aggregated), null, java.util.Set.of());

        assertThat(plan.toInsert()).isEmpty();
        assertThat(plan.toTouch()).containsExactly(migrated);
        assertThat(plan.toResolve()).containsExactly(leftover);
        assertThat(plan.collisions()).isEmpty();
    }
}
