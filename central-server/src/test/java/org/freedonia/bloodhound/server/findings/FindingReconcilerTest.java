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
}
