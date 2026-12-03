package org.freedonia.bloodhound.server.eol;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.freedonia.bloodhound.server.findings.FindingPayload;
import org.freedonia.bloodhound.server.findings.FindingRepository;
import org.freedonia.bloodhound.server.findings.OpenFindingKey;
import org.freedonia.bloodhound.server.findings.ResultIngestionService;
import org.freedonia.bloodhound.server.jobqueue.ScanJobRepository;
import org.freedonia.bloodhound.server.jobqueue.ScanRun;
import org.freedonia.bloodhound.server.jobqueue.ScanRunRepository;
import org.freedonia.bloodhound.server.jobqueue.ScanRunService;
import org.junit.jupiter.api.Test;

/**
 * Mostly exercises {@link EolCorrelationScheduler#toFindings} - pure finding-synthesis
 * logic, no repository/network interaction. The synthesizeFindings tests at the bottom
 * cover the fetched-at-watermark gate that stops a standing EOL match from re-triggering
 * a scan_run/notification on every tick forever - the same bug class
 * VulnerabilityCorrelationScheduler already hit once for real (see its own javadoc).
 */
class EolCorrelationSchedulerTest {

    private final EndOfLifeClient endOfLifeClient = mock(EndOfLifeClient.class);
    private final EolReleaseCacheRepository cacheRepository = mock(EolReleaseCacheRepository.class);
    private final ScanRunRepository scanRunRepository = mock(ScanRunRepository.class);
    private final ScanJobRepository scanJobRepository = mock(ScanJobRepository.class);
    private final ScanRunService scanRunService = mock(ScanRunService.class);
    private final ResultIngestionService resultIngestionService = mock(ResultIngestionService.class);
    private final FindingRepository findingRepository = mock(FindingRepository.class);

    private final EolCorrelationScheduler scheduler = new EolCorrelationScheduler(
            endOfLifeClient, cacheRepository, scanRunRepository, scanJobRepository, scanRunService, resultIngestionService,
            findingRepository);

    private static final UUID TARGET_ID = UUID.randomUUID();

    @Test
    void eolRelease_producesTechEolSoftwareDetectedFinding() {
        EolCandidate candidate = new EolCandidate(TARGET_ID, "example.com", "nginx", "1.29.5");
        EolRelease release = new EolRelease("1.29", true, LocalDate.now().minusDays(30), false, "1.29.8");

        List<FindingPayload> findings = scheduler.toFindings(candidate, release);

        assertThat(findings).hasSize(1);
        FindingPayload finding = findings.get(0);
        assertThat(finding.ruleId()).isEqualTo("TECH_EOL_SOFTWARE_DETECTED");
        assertThat(finding.severity()).isEqualTo("MEDIUM");
        assertThat(finding.affectedAsset()).isEqualTo("example.com (nginx)");
        assertThat(finding.evidence())
                .containsEntry("technology", "nginx")
                .containsEntry("version", "1.29.5")
                .containsEntry("releaseCycle", "1.29")
                .containsEntry("daysPastEol", 30L);
    }

    @Test
    void releaseEolWithin90Days_producesTechEolApproachingFinding() {
        EolCandidate candidate = new EolCandidate(TARGET_ID, "example.com", "PHP", "8.1.0");
        EolRelease release = new EolRelease("8.1", false, LocalDate.now().plusDays(45), true, "8.1.30");

        List<FindingPayload> findings = scheduler.toFindings(candidate, release);

        assertThat(findings).hasSize(1);
        FindingPayload finding = findings.get(0);
        assertThat(finding.ruleId()).isEqualTo("TECH_EOL_APPROACHING");
        assertThat(finding.severity()).isEqualTo("LOW");
        assertThat(finding.evidence()).containsEntry("daysUntilEol", 45L);
    }

    @Test
    void releaseEolMoreThan90DaysAway_noFinding() {
        EolCandidate candidate = new EolCandidate(TARGET_ID, "example.com", "PHP", "8.1.0");
        EolRelease release = new EolRelease("8.1", false, LocalDate.now().plusDays(200), true, "8.1.30");
        assertThat(scheduler.toFindings(candidate, release)).isEmpty();
    }

    @Test
    void maintainedReleaseWithNoScheduledEol_noFinding() {
        EolCandidate candidate = new EolCandidate(TARGET_ID, "example.com", "nginx", "1.31.6");
        EolRelease release = new EolRelease("1.31", false, null, true, "1.31.6");
        assertThat(scheduler.toFindings(candidate, release)).isEmpty();
    }

    private static ScanRun stubRun(UUID targetId) {
        return new ScanRun(UUID.randomUUID(), targetId, "EOL_CORRELATION", null, Instant.now(), null, "COMPLETE");
    }

    @Test
    void firstEverMatchForATarget_noPriorEolCorrelationRun_synthesizesAndCreatesAScanRun() {
        EolCandidate candidate = new EolCandidate(TARGET_ID, "example.com", "nginx", "1.29.5");
        EolRelease release = new EolRelease("1.29", true, LocalDate.now().minusDays(10), false, "1.29.8");
        when(cacheRepository.findEolCandidates(any())).thenReturn(List.of(candidate));
        when(cacheRepository.findAllReleases()).thenReturn(Map.of("nginx", List.of(release)));
        when(cacheRepository.fetchedAtByProduct()).thenReturn(Map.of("nginx", Instant.now()));
        when(scanRunRepository.findLastStartedAt(TARGET_ID, "EOL_CORRELATION")).thenReturn(Optional.empty());
        when(scanRunRepository.insert(eq(TARGET_ID), anyString(), any())).thenReturn(stubRun(TARGET_ID));

        scheduler.synthesizeFindings();

        verify(scanRunRepository).insert(eq(TARGET_ID), eq("EOL_CORRELATION"), any());
        verify(resultIngestionService).ingest(any(), eq(TARGET_ID), eq("EOL_CORRELATION"), any(), any());
    }

    @Test
    void matchUnchangedSinceLastEolCorrelationRun_skipped_noNewScanRunOrNotification() {
        // The exact bug this test locks in: a standing EOL match whose relevant product
        // fetch is no newer than the last synthesis must NOT create another scan_run -
        // that's what spammed a "scan completed" notification every tick forever in the
        // CVE-correlation scheduler before its own watermark fix.
        Instant lastRunAt = Instant.now().minus(1, ChronoUnit.HOURS);
        Instant fetchedAt = lastRunAt.minus(10, ChronoUnit.MINUTES); // older than the last run
        EolCandidate candidate = new EolCandidate(TARGET_ID, "example.com", "nginx", "1.29.5");
        EolRelease release = new EolRelease("1.29", true, LocalDate.now().minusDays(10), false, "1.29.8");
        when(cacheRepository.findEolCandidates(any())).thenReturn(List.of(candidate));
        when(cacheRepository.findAllReleases()).thenReturn(Map.of("nginx", List.of(release)));
        when(cacheRepository.fetchedAtByProduct()).thenReturn(Map.of("nginx", fetchedAt));
        when(scanRunRepository.findLastStartedAt(TARGET_ID, "EOL_CORRELATION")).thenReturn(Optional.of(lastRunAt));

        scheduler.synthesizeFindings();

        verify(scanRunRepository, never()).insert(eq(TARGET_ID), anyString(), any());
        verify(resultIngestionService, never()).ingest(any(), eq(TARGET_ID), anyString(), any(), any());
    }

    @Test
    void productRefetchedSinceLastRun_synthesizesAgain() {
        Instant lastRunAt = Instant.now().minus(1, ChronoUnit.HOURS);
        Instant fetchedAt = Instant.now(); // a real refresh landed something new since last run
        EolCandidate candidate = new EolCandidate(TARGET_ID, "example.com", "nginx", "1.29.5");
        EolRelease release = new EolRelease("1.29", true, LocalDate.now().minusDays(10), false, "1.29.8");
        when(cacheRepository.findEolCandidates(any())).thenReturn(List.of(candidate));
        when(cacheRepository.findAllReleases()).thenReturn(Map.of("nginx", List.of(release)));
        when(cacheRepository.fetchedAtByProduct()).thenReturn(Map.of("nginx", fetchedAt));
        when(scanRunRepository.findLastStartedAt(TARGET_ID, "EOL_CORRELATION")).thenReturn(Optional.of(lastRunAt));
        when(scanRunRepository.insert(eq(TARGET_ID), anyString(), any())).thenReturn(stubRun(TARGET_ID));

        scheduler.synthesizeFindings();

        verify(scanRunRepository).insert(eq(TARGET_ID), eq("EOL_CORRELATION"), any());
    }

    @Test
    void candidateWithNoCachedReleasesYet_skipped_noCrash() {
        EolCandidate candidate = new EolCandidate(TARGET_ID, "example.com", "nginx", "1.29.5");
        when(cacheRepository.findEolCandidates(any())).thenReturn(List.of(candidate));
        when(cacheRepository.findAllReleases()).thenReturn(Map.of());
        when(cacheRepository.fetchedAtByProduct()).thenReturn(Map.of());

        scheduler.synthesizeFindings();

        verify(scanRunRepository, never()).insert(any(), any(), any());
    }

    @Test
    void noCandidatesAtAll_returnsEarly_neverQueriesFurther() {
        when(cacheRepository.findEolCandidates(any())).thenReturn(List.of());

        scheduler.synthesizeFindings();

        verify(cacheRepository, never()).findAllReleases();
    }

    @SuppressWarnings("unchecked")
    private List<FindingPayload> synthesizeAndCapture(List<EolCandidate> candidates, Map<String, List<EolRelease>> releases) {
        when(cacheRepository.findEolCandidates(any())).thenReturn(candidates);
        when(cacheRepository.findAllReleases()).thenReturn(releases);
        when(cacheRepository.fetchedAtByProduct()).thenReturn(Map.of());
        when(scanRunRepository.findLastStartedAt(TARGET_ID, "EOL_CORRELATION")).thenReturn(Optional.empty());
        when(scanRunRepository.insert(eq(TARGET_ID), anyString(), any())).thenReturn(stubRun(TARGET_ID));

        scheduler.synthesizeFindings();

        org.mockito.ArgumentCaptor<List<FindingPayload>> captor = org.mockito.ArgumentCaptor.forClass(List.class);
        verify(resultIngestionService).ingest(any(), eq(TARGET_ID), eq("EOL_CORRELATION"), any(), captor.capture());
        return captor.getValue();
    }

    /** Was: one bare-host asset for every technology, so the reconciler kept one EOL finding per host per rule. */
    @Test
    void severalEolTechnologiesOnOneHost_allSurviveReconciliation_forBothRules() {
        EolRelease eol = new EolRelease("1", true, LocalDate.now().minusDays(10), false, "1.9");
        EolRelease approaching = new EolRelease("2", false, LocalDate.now().plusDays(30), true, "2.9");
        List<FindingPayload> ingested = synthesizeAndCapture(
                List.of(
                        new EolCandidate(TARGET_ID, "example.com", "nginx", "1.1"),
                        new EolCandidate(TARGET_ID, "example.com", "PHP", "1.2"),
                        new EolCandidate(TARGET_ID, "example.com", "jQuery", "2.1"),
                        new EolCandidate(TARGET_ID, "example.com", "Angular", "2.2")),
                Map.of(
                        "nginx", List.of(eol),
                        "PHP", List.of(eol),
                        "jQuery", List.of(approaching),
                        "Angular", List.of(approaching)));

        var plan = org.freedonia.bloodhound.server.findings.FindingReconciler.reconcile(List.of(), ingested);

        assertThat(plan.collisions()).isEmpty();
        assertThat(plan.toInsert()).extracting(f -> f.ruleId() + " " + f.affectedAsset())
                .containsExactlyInAnyOrder(
                        "TECH_EOL_SOFTWARE_DETECTED example.com (nginx)",
                        "TECH_EOL_SOFTWARE_DETECTED example.com (PHP)",
                        "TECH_EOL_APPROACHING example.com (jQuery)",
                        "TECH_EOL_APPROACHING example.com (Angular)");
    }

    @Test
    void sameTechnologyAtTwoEolVersionsOnOneHost_eachVersionGetsItsOwnAsset() {
        EolRelease eol = new EolRelease("1", true, LocalDate.now().minusDays(10), false, "1.9");
        List<FindingPayload> ingested = synthesizeAndCapture(
                List.of(
                        new EolCandidate(TARGET_ID, "example.com", "jQuery", "1.11.0"),
                        new EolCandidate(TARGET_ID, "example.com", "jQuery", "1.12.4")),
                Map.of("jQuery", List.of(eol)));

        assertThat(ingested).extracting(FindingPayload::affectedAsset)
                .containsExactlyInAnyOrder("example.com (jQuery 1.11.0)", "example.com (jQuery 1.12.4)");
    }

    /** A TECH_EOL_* finding whose fingerprint has gone, on a target with no candidate left: resolved now, not never. */
    @Test
    @SuppressWarnings("unchecked")
    void targetWithNoCandidateLeftButAnOpenFinding_isReSynthesizedEmpty() {
        when(cacheRepository.findEolCandidates(any())).thenReturn(List.of());
        when(findingRepository.findOpenKeysByModuleForActiveTargets("EOL_CORRELATION")).thenReturn(Map.of(
                TARGET_ID, List.of(new OpenFindingKey(UUID.randomUUID(), "TECH_EOL_SOFTWARE_DETECTED", "example.com (PHP)"))));
        when(scanRunRepository.insert(eq(TARGET_ID), anyString(), any())).thenReturn(stubRun(TARGET_ID));

        scheduler.synthesizeFindings();

        org.mockito.ArgumentCaptor<List<FindingPayload>> captor = org.mockito.ArgumentCaptor.forClass(List.class);
        verify(resultIngestionService).ingest(any(), eq(TARGET_ID), eq("EOL_CORRELATION"), any(), captor.capture());
        assertThat(captor.getValue()).isEmpty();
    }
}
