package org.freedonia.bloodhound.server.jobqueue;

import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/**
 * Claims jobs on behalf of polling workers, and reaps leases that expired
 * without a heartbeat/result so a crashed or network-partitioned worker
 * doesn't strand a job forever - plus, since a heartbeat alone proves only
 * that the worker's JVM is alive, jobs that have simply been held too long
 * (see {@link #reapOverdueJobs}). All of it operates through
 * {@link ScanJobRepository}'s single-statement, FOR UPDATE SKIP LOCKED-backed
 * SQL - the correctness property that matters here (no job double-claimed,
 * none silently dropped) lives in that SQL, not in this class.
 */
@Service
public class JobClaimService {

    private static final Logger log = LoggerFactory.getLogger(JobClaimService.class);

    private final ScanJobRepository scanJobRepository;
    private final ScanJobAttemptRepository scanJobAttemptRepository;
    private final ScanRunService scanRunService;
    private final WorkerRepository workerRepository;
    private final int leaseMinutes;
    private final int maxRunMinutes;

    /**
     * How much longer than a worker's own longest job deadline the max-run-time backstop must be
     * before {@link #claim} stops warning about it. Covers the worker's deadline-failure report
     * (up to 45s), one reaper interval, and clock skew between "the worker started the job" and
     * {@code claimed_at} - with room to spare, since the cost of the backstop firing early is a
     * legitimately long scan thrown away and retried.
     */
    static final int MAX_RUN_MARGIN_SECONDS = 300;

    /** Rate limit for the misconfiguration warning in {@link #claim} - workers poll every few seconds. */
    private static final long BACKSTOP_WARNING_INTERVAL_MS = 10 * 60 * 1000L;

    private final java.util.concurrent.atomic.AtomicLong lastBackstopWarningAt =
            new java.util.concurrent.atomic.AtomicLong(0);

    public JobClaimService(
            ScanJobRepository scanJobRepository,
            ScanJobAttemptRepository scanJobAttemptRepository,
            ScanRunService scanRunService,
            WorkerRepository workerRepository,
            @Value("${bloodhound.jobqueue.lease-minutes:5}") int leaseMinutes,
            @Value("${bloodhound.jobqueue.max-run-minutes:60}") int maxRunMinutes) {
        if (maxRunMinutes <= leaseMinutes) {
            // Refusing to start is deliberate: at or below the lease length this would reap
            // every job a worker was still in the middle of, heartbeats notwithstanding.
            throw new IllegalStateException("bloodhound.jobqueue.max-run-minutes (" + maxRunMinutes
                    + ") must be greater than bloodhound.jobqueue.lease-minutes (" + leaseMinutes + ")");
        }
        this.maxRunMinutes = maxRunMinutes;
        this.scanJobRepository = scanJobRepository;
        this.scanJobAttemptRepository = scanJobAttemptRepository;
        this.scanRunService = scanRunService;
        this.workerRepository = workerRepository;
        this.leaseMinutes = leaseMinutes;
    }

    /** @param workerMaxJobDeadlineSeconds see ClaimJobsRequest - null from a worker that predates per-job deadlines */
    public List<ScanJob> claim(String workerId, int capacity, Long workerMaxJobDeadlineSeconds) {
        warnIfBackstopTooShort(workerId, workerMaxJobDeadlineSeconds);
        // Recorded on every call, whether or not a job is actually returned below - this
        // is what makes an idle worker (nothing to claim) still show up as online in
        // WorkersController, since it's polling this endpoint on a fixed interval either way.
        workerRepository.heartbeat(workerId);
        List<ScanJob> claimed =
                scanJobRepository.claim(workerId, capacity, leaseMinutes, ScanRunService.allTier2ModuleTypes());
        // attemptCount on the row is the count *before* this try (0 for a fresh job) - +1 makes
        // the logged attempt_number 1-indexed, matching how a human reads a retry timeline.
        claimed.forEach(job -> {
            scanJobAttemptRepository.startAttempt(job.id(), job.attemptCount() + 1, workerId);
            workerRepository.setCurrentJob(workerId, job.id());
        });
        return claimed;
    }

    /**
     * The two settings live in two different services' configuration (the worker's
     * bloodhound.worker.job-deadline.*, this service's bloodhound.jobqueue.max-run-minutes) and
     * nothing structural stops an operator raising one without the other. If the backstop ends
     * up shorter than a worker's own deadline it starts reaping healthy long-running jobs - a
     * failure that would otherwise show up only as mysteriously retried deep scans. Every worker
     * reports its longest deadline on every claim, so the mismatch is detected the first time a
     * misconfigured worker polls and logged (at most once per ten minutes) until it is fixed.
     * A warning rather than a refusal: turning workers away would stop all scanning over a
     * setting whose worst effect is some wasted retries.
     */
    private void warnIfBackstopTooShort(String workerId, Long workerMaxJobDeadlineSeconds) {
        if (workerMaxJobDeadlineSeconds == null
                || workerMaxJobDeadlineSeconds + MAX_RUN_MARGIN_SECONDS <= maxRunMinutes * 60L) {
            return;
        }
        long now = System.currentTimeMillis();
        long last = lastBackstopWarningAt.get();
        if (now - last >= BACKSTOP_WARNING_INTERVAL_MS && lastBackstopWarningAt.compareAndSet(last, now)) {
            log.warn(
                    "MISCONFIGURATION: worker {} lets a job run for up to {}s, but bloodhound.jobqueue.max-run-minutes "
                            + "is {} ({}s) - the max-run-time reaper needs at least {}s of margin over the longest "
                            + "worker deadline or it will reap legitimately long jobs. Raise JOBQUEUE_MAX_RUN_MINUTES "
                            + "or lower the worker's job deadlines.",
                    workerId,
                    workerMaxJobDeadlineSeconds,
                    maxRunMinutes,
                    maxRunMinutes * 60L,
                    MAX_RUN_MARGIN_SECONDS);
        }
    }

    @Scheduled(fixedDelayString = "${bloodhound.jobqueue.reaper-interval-ms:30000}")
    public void reapExpiredLeases() {
        List<ScanJobRepository.ReapedJob> reaped = scanJobRepository.reapExpiredLeases();
        if (!reaped.isEmpty()) {
            log.warn("lease reaper: {} job(s) had an expired lease", reaped.size());
        }
        closeOut(reaped, ScanJobRepository.LEASE_EXPIRED_DETAIL);
    }

    /**
     * The backstop behind the lease reaper above - see {@link ScanJobRepository#reapOverdueJobs}
     * for what it catches that an expired-lease check cannot. A separate scheduled method on the
     * same interval rather than a second statement inside {@link #reapExpiredLeases}, so a
     * failure in one never stops the other from running.
     */
    @Scheduled(fixedDelayString = "${bloodhound.jobqueue.reaper-interval-ms:30000}")
    public void reapOverdueJobs() {
        List<ScanJobRepository.ReapedJob> reaped = scanJobRepository.reapOverdueJobs(maxRunMinutes);
        if (reaped.isEmpty()) {
            return;
        }
        // Each of these is a worker that kept heartbeating for a job it should have given up on
        // long ago - worth a line per job, with the worker named, since it means that worker's
        // own deadline did not fire.
        reaped.forEach(r -> log.warn(
                "max-run-time reaper: job {} held by worker {} for more than {} min despite live heartbeats - now {}",
                r.jobId(),
                r.workerId(),
                maxRunMinutes,
                r.newStatus()));
        closeOut(reaped, ScanJobRepository.maxRunTimeExceededDetail(maxRunMinutes));
    }

    /** Shared tail of both reapers: close each job's open attempt row, release the worker's current-job marker, and complete any run whose last job just went terminal. */
    private void closeOut(List<ScanJobRepository.ReapedJob> reaped, String errorDetail) {
        reaped.forEach(r -> {
            scanJobAttemptRepository.completeAttempt(r.jobId(), "TIMED_OUT_REAPED", errorDetail, null);
            if (r.workerId() != null) {
                workerRepository.clearCurrentJob(r.workerId(), r.jobId());
            }
        });
        reaped.stream()
                .filter(r -> "FAILED".equals(r.newStatus()))
                .map(ScanJobRepository.ReapedJob::scanRunId)
                .distinct()
                .forEach(scanRunService::checkAndCompleteRun);
    }
}
