package org.freedonia.bloodhound.server.jobqueue;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

/**
 * The service half of the two reapers and of the claim-time backstop check - what happens to
 * the attempt row, the worker's current-job marker and the run once the repository has decided
 * which jobs to take back. The SQL that makes that decision (ScanJobRepository#reapOverdueJobs /
 * #reapExpiredLeases) is not covered here: like the rest of the queue SQL it needs a real
 * Postgres (see ScanJobRepositoryTest's own note).
 */
@ExtendWith(OutputCaptureExtension.class)
class JobClaimServiceTest {

    private static final int LEASE_MINUTES = 5;
    private static final int MAX_RUN_MINUTES = 60;

    private final ScanJobRepository scanJobRepository = mock(ScanJobRepository.class);
    private final ScanJobAttemptRepository scanJobAttemptRepository = mock(ScanJobAttemptRepository.class);
    private final ScanRunService scanRunService = mock(ScanRunService.class);
    private final WorkerRepository workerRepository = mock(WorkerRepository.class);

    private JobClaimService service() {
        return new JobClaimService(
                scanJobRepository, scanJobAttemptRepository, scanRunService, workerRepository, LEASE_MINUTES,
                MAX_RUN_MINUTES);
    }

    @Test
    void overdueJob_withAttemptsLeft_isRequeued_attemptClosedAsTimedOutReaped_runNotCompleted() {
        UUID jobId = UUID.randomUUID();
        UUID runId = UUID.randomUUID();
        when(scanJobRepository.reapOverdueJobs(MAX_RUN_MINUTES))
                .thenReturn(List.of(new ScanJobRepository.ReapedJob(jobId, runId, "PENDING", "worker-1")));

        service().reapOverdueJobs();

        // Existing outcome value on purpose (TIMED_OUT_REAPED is already in the CHECK constraint
        // and the UI); the error detail is what tells the two reapers apart.
        verify(scanJobAttemptRepository)
                .completeAttempt(
                        jobId,
                        "TIMED_OUT_REAPED",
                        "maximum run time exceeded: still claimed after 60 min, reaped regardless of heartbeats",
                        null);
        verify(workerRepository).clearCurrentJob("worker-1", jobId);
        verify(scanRunService, never()).checkAndCompleteRun(any());
    }

    @Test
    void overdueJob_outOfAttempts_goesFailed_andItsRunIsCheckedForCompletion() {
        // The end state of a poison job: after max_attempts runs it is terminal, and the run it
        // belongs to is allowed to finish rather than waiting on it forever.
        UUID runId = UUID.randomUUID();
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        when(scanJobRepository.reapOverdueJobs(MAX_RUN_MINUTES))
                .thenReturn(List.of(
                        new ScanJobRepository.ReapedJob(first, runId, "FAILED", "worker-1"),
                        new ScanJobRepository.ReapedJob(second, runId, "FAILED", "worker-2")));

        service().reapOverdueJobs();

        verify(scanJobAttemptRepository, times(2)).completeAttempt(any(), eq("TIMED_OUT_REAPED"), any(), eq(null));
        verify(scanRunService, times(1)).checkAndCompleteRun(runId);
    }

    @Test
    void nothingOverdue_touchesNothing() {
        when(scanJobRepository.reapOverdueJobs(MAX_RUN_MINUTES)).thenReturn(List.of());

        service().reapOverdueJobs();

        verifyNoInteractions(scanJobAttemptRepository, workerRepository, scanRunService);
    }

    @Test
    void maxRunTimeReaper_usesTheConfiguredLimit() {
        when(scanJobRepository.reapOverdueJobs(anyInt())).thenReturn(List.of());

        new JobClaimService(scanJobRepository, scanJobAttemptRepository, scanRunService, workerRepository, 5, 90)
                .reapOverdueJobs();

        verify(scanJobRepository).reapOverdueJobs(90);
    }

    @Test
    void expiredLease_stillClosedOutExactlyAsBefore() {
        UUID jobId = UUID.randomUUID();
        UUID runId = UUID.randomUUID();
        when(scanJobRepository.reapExpiredLeases())
                .thenReturn(List.of(new ScanJobRepository.ReapedJob(jobId, runId, "FAILED", "worker-3")));

        service().reapExpiredLeases();

        verify(scanJobAttemptRepository)
                .completeAttempt(jobId, "TIMED_OUT_REAPED", "lease expired without heartbeat/result", null);
        verify(workerRepository).clearCurrentJob("worker-3", jobId);
        verify(scanRunService).checkAndCompleteRun(runId);
    }

    @Test
    void maxRunMinutes_notLongerThanTheLease_refusesToStart() {
        assertThatThrownBy(() -> new JobClaimService(
                        scanJobRepository, scanJobAttemptRepository, scanRunService, workerRepository, 5, 5))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("max-run-minutes");
    }

    @Test
    void claim_fromAWorkerWhoseDeadlinesFitUnderTheBackstop_logsNoWarning(CapturedOutput output) {
        when(scanJobRepository.claim(any(), anyInt(), anyInt(), anyList())).thenReturn(List.of());

        // The shipped worker default: 45 min + 30s grace against a 60 min backstop.
        service().claim("worker-1", 1, 45 * 60 + 30L);
        // And a worker from before per-job deadlines existed, which sends nothing.
        service().claim("worker-old", 1, null);

        assertThat(output.getAll()).doesNotContain("MISCONFIGURATION");
        verify(workerRepository).heartbeat("worker-1");
        verify(workerRepository).heartbeat("worker-old");
    }

    @Test
    void claim_fromAWorkerWhoseDeadlineReachesTheBackstop_warns_butStillServesTheClaim(CapturedOutput output) {
        when(scanJobRepository.claim(any(), anyInt(), anyInt(), anyList())).thenReturn(List.of());
        JobClaimService service = service();

        // Someone raised a worker deadline to 58 minutes and left the server's 60 alone: inside
        // the five-minute margin, so healthy long jobs are at risk of being reaped.
        service.claim("worker-1", 1, 58 * 60L);
        service.claim("worker-1", 1, 58 * 60L);
        service.claim("worker-2", 1, 58 * 60L);

        assertThat(output.getAll()).contains("MISCONFIGURATION").contains("worker-1").contains("max-run-minutes");
        // Workers poll every few seconds - once per ten minutes is enough to be seen.
        assertThat(output.getAll().split("MISCONFIGURATION", -1)).hasSize(2);
        verify(scanJobRepository, times(3)).claim(any(), anyInt(), anyInt(), anyList());
    }

    @Test
    void errorDetails_areDistinct_andNameTheLimit() {
        assertThat(ScanJobRepository.maxRunTimeExceededDetail(60))
                .isEqualTo("maximum run time exceeded: still claimed after 60 min, reaped regardless of heartbeats")
                .isNotEqualTo(ScanJobRepository.LEASE_EXPIRED_DETAIL);
        assertThat(ScanJobRepository.LEASE_EXPIRED_DETAIL).isEqualTo("lease expired without heartbeat/result");
    }
}
