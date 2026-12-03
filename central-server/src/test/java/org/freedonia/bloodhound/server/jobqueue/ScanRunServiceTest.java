package org.freedonia.bloodhound.server.jobqueue;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.freedonia.bloodhound.server.bucketbrute.BucketBruteForceCheckRepository;
import org.freedonia.bloodhound.server.bucketbrute.BucketBruteForceCursorRepository;
import org.freedonia.bloodhound.server.compound.CompoundRiskAnalysisService;
import org.freedonia.bloodhound.server.findings.FindingRepository;
import org.freedonia.bloodhound.server.notification.NotificationService;
import org.freedonia.bloodhound.server.scoring.ScoreSnapshotService;
import org.freedonia.bloodhound.server.subdomain.SubdomainRepository;
import org.freedonia.bloodhound.server.target.Target;
import org.freedonia.bloodhound.server.target.TargetRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * No test coverage existed for ScanRunService/createDeepScan before this - added alongside the
 * BUCKET_BRUTE_FORCE target-scoped dispatch change specifically to lock in the pre-existing
 * per-host fanout behavior (PORT_SCAN_DEEP/ZAP_ACTIVE_SCAN/NUCLEI_SCAN) before touching the
 * method, not just to cover the new module.
 */
class ScanRunServiceTest {

    private final ScanRunRepository scanRunRepository = mock(ScanRunRepository.class);
    private final ScanJobRepository scanJobRepository = mock(ScanJobRepository.class);
    private final ScoreSnapshotService scoreSnapshotService = mock(ScoreSnapshotService.class);
    private final CompoundRiskAnalysisService compoundRiskAnalysisService = mock(CompoundRiskAnalysisService.class);
    private final SubdomainRepository subdomainRepository = mock(SubdomainRepository.class);
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final TargetRepository targetRepository = mock(TargetRepository.class);
    private final FindingRepository findingRepository = mock(FindingRepository.class);
    private final NotificationService notificationService = mock(NotificationService.class);
    private final BucketBruteForceCheckRepository bucketBruteForceCheckRepository =
            mock(BucketBruteForceCheckRepository.class);
    private final BucketBruteForceCursorRepository bucketBruteForceCursorRepository =
            mock(BucketBruteForceCursorRepository.class);

    private final ScanRunService service = new ScanRunService(
            scanRunRepository,
            scanJobRepository,
            scoreSnapshotService,
            compoundRiskAnalysisService,
            subdomainRepository,
            objectMapper,
            targetRepository,
            findingRepository,
            notificationService,
            bucketBruteForceCheckRepository,
            bucketBruteForceCursorRepository);

    private final UUID targetId = UUID.randomUUID();
    private final UUID triggeredByUserId = UUID.randomUUID();
    private final UUID runId = UUID.randomUUID();

    private void stub(List<String> subdomains) {
        ScanRun run = new ScanRun(runId, targetId, "MANUAL", triggeredByUserId, Instant.now(), null, "RUNNING");
        when(scanRunRepository.insert(targetId, "MANUAL", triggeredByUserId)).thenReturn(run);
        Target target = new Target(
                targetId, UUID.randomUUID(), "acme.com", "OWN", "AUTHORIZED", 86400, Instant.now(), true, Instant.now(), null);
        when(targetRepository.findById(targetId)).thenReturn(Optional.of(target));
        when(subdomainRepository.findHostnamesForFanout(eq(targetId), any(Integer.class))).thenReturn(subdomains);
        when(bucketBruteForceCheckRepository.findRecentlyCheckedKeys(eq(targetId), any(Instant.class)))
                .thenReturn(Set.of());
    }

    @Test
    void hostFanoutModules_dispatchOncePerHost_rootPlusEverySubdomain() {
        stub(List.of("api.acme.com", "www.acme.com"));

        service.createDeepScan(targetId, triggeredByUserId);

        // 5 host-fanout module types x 3 hosts (root + 2 subdomains) = 15 jobs.
        for (String moduleType : List.of(
                "PORT_SCAN_DEEP", "ZAP_ACTIVE_SCAN", "NUCLEI_SCAN", "EXPOSURE_CHECKS", "SUBDOMAIN_TAKEOVER_CHECK")) {
            verify(scanJobRepository, times(3)).insert(eq(runId), eq(targetId), eq(moduleType), any(String.class));
        }
    }

    @Test
    void deepScan_alsoDispatchesEveryTier1Job_notJustTier2() {
        // A product review found "Deep scan" was previously Tier-2-only, silently skipping the
        // regular Tier 1 checks (DNS posture, headers, TLS, WHOIS, breach correlation, etc.)
        // entirely - "deep" should mean "everything a regular scan does, plus more," never less.
        stub(List.of("api.acme.com"));
        service.setBreachCorrelationEnabled("true");

        service.createDeepScan(targetId, triggeredByUserId);

        for (String moduleType : List.of(
                "DNS_POSTURE",
                "HTTP_HEADERS",
                "TLS_ANALYSIS",
                "SUBDOMAIN_ENUM",
                "PORT_SCAN_LIGHT",
                "WHOIS",
                "TECH_FINGERPRINT",
                "TYPOSQUAT_MONITOR",
                "APP_STORE_MONITOR",
                "BREACH_CORRELATION",
                "DOCUMENT_METADATA")) {
            verify(scanJobRepository, times(1)).insert(eq(runId), eq(targetId), eq(moduleType), any(String.class));
        }
        // EXPOSURE_CHECKS is intentionally not Tier 1 any more (see ScanRunService's own comment)
        // - it's covered by hostFanoutModules_dispatchOncePerHost_rootPlusEverySubdomain instead,
        // dispatched once per host like the other Tier 2 modules, not once per run.
    }

    @Test
    void breachCorrelation_notQueued_whenNoHibpKeyConfigured() {
        stub(List.of());

        service.createDeepScan(targetId, triggeredByUserId);

        verify(scanJobRepository, never()).insert(eq(runId), eq(targetId), eq("BREACH_CORRELATION"), any(String.class));
        verify(scanJobRepository, times(1)).insert(eq(runId), eq(targetId), eq("DNS_POSTURE"), any(String.class));
    }

    @Test
    void breachCorrelation_notQueued_forCompetitorTarget_evenWithKey() {
        // HIBP only returns data for domains verified as yours - never for a competitor.
        ScanRun run = new ScanRun(runId, targetId, "SCHEDULED", null, Instant.now(), null, "RUNNING");
        when(scanRunRepository.insert(targetId, "SCHEDULED", null)).thenReturn(run);
        Target competitor = new Target(
                targetId, UUID.randomUUID(), "rival.com", "COMPETITOR", "UNAUTHORIZED", 86400, Instant.now(), true, Instant.now(), null);
        when(targetRepository.findById(targetId)).thenReturn(Optional.of(competitor));
        when(subdomainRepository.findHostnamesForFanout(eq(targetId), any(Integer.class))).thenReturn(List.of());
        service.setBreachCorrelationEnabled("true");

        service.createTriggeredScan(targetId, "SCHEDULED");

        verify(scanJobRepository, never()).insert(eq(runId), eq(targetId), eq("BREACH_CORRELATION"), any(String.class));
        verify(scanJobRepository, times(1)).insert(eq(runId), eq(targetId), eq("WHOIS"), any(String.class));
    }

    @Test
    void scheduledDeepScan_recordsSchedulerTrigger_withNoUser() {
        ScanRun run = new ScanRun(runId, targetId, "SCHEDULED", null, Instant.now(), null, "RUNNING");
        when(scanRunRepository.insert(targetId, "SCHEDULED", null)).thenReturn(run);
        Target target = new Target(
                targetId, UUID.randomUUID(), "acme.com", "OWN", "AUTHORIZED", 86400, Instant.now(), true, Instant.now(), null);
        when(targetRepository.findById(targetId)).thenReturn(Optional.of(target));
        when(subdomainRepository.findHostnamesForFanout(eq(targetId), any(Integer.class))).thenReturn(List.of());
        when(bucketBruteForceCheckRepository.findRecentlyCheckedKeys(eq(targetId), any(Instant.class))).thenReturn(Set.of());

        service.createDeepScan(targetId, "SCHEDULED", null);

        verify(scanRunRepository).insert(targetId, "SCHEDULED", null);
        verify(scanJobRepository, times(1)).insert(eq(runId), eq(targetId), eq("ZAP_ACTIVE_SCAN"), any(String.class));
    }

    @Test
    void bucketBruteForce_dispatchesExactlyOnce_regardlessOfSubdomainCount() {
        stub(List.of("api.acme.com", "www.acme.com", "shop.acme.com"));

        service.createDeepScan(targetId, triggeredByUserId);

        // Not fanned out per host, unlike PORT_SCAN_DEEP/ZAP_ACTIVE_SCAN/NUCLEI_SCAN above -
        // exactly one job no matter how many known subdomains this target has.
        verify(scanJobRepository, times(1)).insert(eq(runId), eq(targetId), eq("BUCKET_BRUTE_FORCE"), any(String.class));
    }

    @Test
    void dnsZoneExploit_dispatchesExactlyOnce_regardlessOfSubdomainCount() {
        stub(List.of("api.acme.com", "www.acme.com", "shop.acme.com"));

        service.createDeepScan(targetId, triggeredByUserId);

        // Target-scoped like BUCKET_BRUTE_FORCE, not fanned out per host - a domain's
        // nameservers are a domain-wide concern, not a per-subdomain one.
        verify(scanJobRepository, times(1)).insert(eq(runId), eq(targetId), eq("DNS_ZONE_EXPLOIT"), any(String.class));
    }

    @Test
    void dnsZoneExploitPayload_isEmpty_notBucketBruteForcesCooldownOrCursorData() {
        stub(List.of());
        when(bucketBruteForceCursorRepository.currentPosition(targetId)).thenReturn(4350);

        service.createDeepScan(targetId, triggeredByUserId);

        // targetScopedPayload is shared across every TIER2_TARGET_SCOPED_MODULE_TYPES entry -
        // this locks in that only BUCKET_BRUTE_FORCE actually gets its cooldown/cursor data, not
        // every module type in that list.
        ArgumentCaptor<String> payloadCaptor = ArgumentCaptor.forClass(String.class);
        verify(scanJobRepository).insert(eq(runId), eq(targetId), eq("DNS_ZONE_EXPLOIT"), payloadCaptor.capture());
        assertThat(payloadCaptor.getValue()).isEqualTo("{}");
    }

    @Test
    void bucketBruteForce_withNoSubdomainsKnownYet_stillDispatchesOnce() {
        stub(List.of());

        service.createDeepScan(targetId, triggeredByUserId);

        verify(scanJobRepository, times(1)).insert(eq(runId), eq(targetId), eq("BUCKET_BRUTE_FORCE"), any(String.class));
        verify(scanJobRepository, times(1)).insert(eq(runId), eq(targetId), eq("DNS_ZONE_EXPLOIT"), any(String.class));
        for (String moduleType : List.of(
                "PORT_SCAN_DEEP", "ZAP_ACTIVE_SCAN", "NUCLEI_SCAN", "SUBDOMAIN_TAKEOVER_CHECK")) {
            verify(scanJobRepository, times(1)).insert(eq(runId), eq(targetId), eq(moduleType), any(String.class));
        }
    }

    @Test
    void bucketBruteForcePayload_carriesRecentlyCheckedExclusionKeys() {
        stub(List.of());
        when(bucketBruteForceCheckRepository.findRecentlyCheckedKeys(eq(targetId), any(Instant.class)))
                .thenReturn(Set.of("acme-backup|AWS_S3"));

        service.createDeepScan(targetId, triggeredByUserId);

        ArgumentCaptor<String> payloadCaptor = ArgumentCaptor.forClass(String.class);
        verify(scanJobRepository).insert(eq(runId), eq(targetId), eq("BUCKET_BRUTE_FORCE"), payloadCaptor.capture());
        assertThat(payloadCaptor.getValue()).contains("acme-backup|AWS_S3");
    }

    @Test
    void bucketBruteForcePayload_withNothingRecentlyChecked_carriesEmptyExclusionList() {
        stub(List.of());

        service.createDeepScan(targetId, triggeredByUserId);

        ArgumentCaptor<String> payloadCaptor = ArgumentCaptor.forClass(String.class);
        verify(scanJobRepository).insert(eq(runId), eq(targetId), eq("BUCKET_BRUTE_FORCE"), payloadCaptor.capture());
        assertThat(payloadCaptor.getValue()).contains("\"excludeKeys\":[]");
    }

    @Test
    void bucketBruteForcePayload_carriesCurrentLargeWordlistCursorPosition() {
        stub(List.of());
        when(bucketBruteForceCursorRepository.currentPosition(targetId)).thenReturn(4350);

        service.createDeepScan(targetId, triggeredByUserId);

        ArgumentCaptor<String> payloadCaptor = ArgumentCaptor.forClass(String.class);
        verify(scanJobRepository).insert(eq(runId), eq(targetId), eq("BUCKET_BRUTE_FORCE"), payloadCaptor.capture());
        assertThat(payloadCaptor.getValue())
                .contains("\"largeWordlistOffset\":4350")
                .contains("\"largeWordlistBatchSize\":150");
    }

    @Test
    void bucketBruteForcePayload_noCursorRowYet_startsFromZero() {
        stub(List.of());
        // No stubbing of currentPosition - Mockito's default int return is 0, matching
        // BucketBruteForceCursorRepository's own documented "no row yet -> position 0" contract.

        service.createDeepScan(targetId, triggeredByUserId);

        ArgumentCaptor<String> payloadCaptor = ArgumentCaptor.forClass(String.class);
        verify(scanJobRepository).insert(eq(runId), eq(targetId), eq("BUCKET_BRUTE_FORCE"), payloadCaptor.capture());
        assertThat(payloadCaptor.getValue()).contains("\"largeWordlistOffset\":0");
    }

    @Test
    void cancel_runningRun_movesNonTerminalJobsToCancelled() {
        when(scanRunRepository.markComplete(runId, "CANCELLED")).thenReturn(true);

        boolean applied = service.cancel(runId);

        assertThat(applied).isTrue();
        verify(scanJobRepository).cancelNonTerminalForRun(runId);
    }

    @Test
    void cancel_alreadyTerminalRun_noOp_doesNotTouchJobs() {
        // markComplete's own guard (status = 'RUNNING') is what makes this a no-op for a run
        // that's already COMPLETE/FAILED/CANCELLED - same "applies exactly once" contract
        // checkAndCompleteRun already relies on.
        when(scanRunRepository.markComplete(runId, "CANCELLED")).thenReturn(false);

        boolean applied = service.cancel(runId);

        assertThat(applied).isFalse();
        verify(scanJobRepository, org.mockito.Mockito.never()).cancelNonTerminalForRun(any());
    }

    private ScanJob scanJob(String moduleType, String status) {
        return new ScanJob(
                UUID.randomUUID(),
                runId,
                targetId,
                moduleType,
                status,
                (short) 0,
                Instant.now(),
                null,
                null,
                null,
                0,
                3,
                "{}",
                null,
                null,
                Instant.now());
    }

    @Test
    void checkAndCompleteRun_onlyCompleteAndUnreachableJobs_marksRunComplete() {
        // A confirmed-dead host is a correct scan outcome, not a failure - a run made up
        // entirely of COMPLETE and UNREACHABLE jobs (no genuine FAILED job) should report
        // COMPLETE, per the user's own call ("I dont think veerified down infra should be
        // classed as a failure then").
        when(scanJobRepository.findByScanRunId(runId))
                .thenReturn(List.of(scanJob("NUCLEI_SCAN", "COMPLETE"), scanJob("PORT_SCAN_DEEP", "UNREACHABLE")));
        when(scanRunRepository.markComplete(runId, "COMPLETE")).thenReturn(true);

        service.checkAndCompleteRun(runId);

        verify(scanRunRepository).markComplete(runId, "COMPLETE");
    }

    @Test
    void checkAndCompleteRun_anyGenuineFailure_marksRunPartialFailure_evenAlongsideUnreachable() {
        when(scanJobRepository.findByScanRunId(runId))
                .thenReturn(List.of(
                        scanJob("NUCLEI_SCAN", "FAILED"),
                        scanJob("PORT_SCAN_DEEP", "UNREACHABLE"),
                        scanJob("ZAP_ACTIVE_SCAN", "COMPLETE")));
        when(scanRunRepository.markComplete(runId, "PARTIAL_FAILURE")).thenReturn(true);

        service.checkAndCompleteRun(runId);

        verify(scanRunRepository).markComplete(runId, "PARTIAL_FAILURE");
    }

    @Test
    void checkAndCompleteRun_unreachableJobStillPending_doesNotCompleteRunYet() {
        // UNREACHABLE must count as terminal (isTerminal), not leave the run stuck waiting
        // forever - same reasoning as COMPLETE/FAILED/CANCELLED already do.
        when(scanJobRepository.findByScanRunId(runId))
                .thenReturn(List.of(scanJob("NUCLEI_SCAN", "RUNNING"), scanJob("PORT_SCAN_DEEP", "UNREACHABLE")));

        service.checkAndCompleteRun(runId);

        verify(scanRunRepository, org.mockito.Mockito.never()).markComplete(any(), any());
    }
}
