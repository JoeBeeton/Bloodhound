package org.freedonia.bloodhound.worker.jobpoll;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.freedonia.bloodhound.common.scanmodule.HostUnreachableException;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.worker.jobpoll.dto.ClaimRequest;
import org.freedonia.bloodhound.worker.jobpoll.dto.ClaimedJob;
import org.freedonia.bloodhound.worker.jobpoll.dto.FailRequest;
import org.freedonia.bloodhound.worker.jobpoll.dto.FindingPayload;
import org.freedonia.bloodhound.worker.jobpoll.dto.ResultRequest;
import org.freedonia.bloodhound.worker.modules.ScanModuleRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

/**
 * Claims jobs from central-server, dispatches each to the ScanModule
 * registered for its module_type, and reports the outcome back.
 *
 * <p>Jobs claimed in one poll cycle are executed sequentially, one at a
 * time (see {@link #poll}) - not concurrently. Because a job's lease clock
 * starts ticking the moment it's claimed, not when this loop actually starts
 * executing it, a claimed-but-not-yet-started job sitting behind another one
 * in the same batch gets no heartbeat protection at all until its turn
 * comes. With the default capacity of 1 (see worker/application.yml) this
 * never happens; it's called out here as a known limitation if capacity is
 * ever configured above 1 without also making dispatch concurrent.
 *
 * <h2>The per-job deadline</h2>
 *
 * <p>A security review found that one hostile (or merely broken) scanned host could take a
 * worker out of service for good. {@code module.execute()} used to be called inline on the
 * polling thread with nothing bounding it, while {@link JobHeartbeatSender} kept extending the
 * job's lease from a separate thread for as long as that call had not returned - so the lease
 * reaper on central-server, which only acts on a lease that has EXPIRED, never fired. The
 * heartbeat proved the JVM was alive, not that the job was making progress. Anything that
 * blocked {@code execute()} forever (an HTTP body that never ends, an SPF tree with unbounded
 * fan-out, a regex gone quadratic on a crafted page) parked that worker until someone restarted
 * the container; three such jobs stopped all scanning for every tenant, with all three
 * containers still reporting healthy. Each of those specific causes has been fixed at its source
 * (SafeHttpGet#send, DnsRecordFetcher's SPF budget, the bounded regexes) - this deadline is the
 * layer that does not depend on having found them all.
 *
 * <p>Every job therefore runs on its own dedicated thread while the polling thread waits for
 * it, for at most that module type's deadline ({@link JobDeadlines}). When a job is still
 * running at its deadline, in this order (see {@link #abandon}):
 * <ol>
 *   <li><b>The heartbeat is stopped.</b> First, so that from this instant the lease can only
 *       run down. If every later step fails - central-server unreachable, this process killed
 *       mid-sequence - the existing lease reaper still reclaims the job within one lease period
 *       (5 minutes) and counts the attempt.
 *   <li><b>The job thread is interrupted.</b> Most blocking in the modules is interruptible
 *       (the JDK HttpClient, Future.get in the fan-out helpers, sleeps), and the common case is
 *       that the module unwinds promptly.
 *   <li><b>The failure is reported to central-server</b>, with a "job deadline exceeded ..."
 *       error detail and the log captured so far, through the ordinary {@code /fail} endpoint.
 *       That makes it count against the job's attempt limit exactly like any other failure (see
 *       central-server's ScanJobRepository#fail), which is what stops a poison target from being
 *       retried forever: three attempts by default, then FAILED. The report is made BEFORE
 *       waiting out the grace period and before any exit, and is itself time-bounded (the
 *       RestClient's own connect/read timeouts, plus an outer limit), so it can neither be
 *       skipped by the exit nor delay it indefinitely.
 *   <li><b>The thread gets a grace period to actually stop</b> (30s by default), re-interrupted
 *       once a second: a lot of module code catches {@code Exception} around a single probe and
 *       carries on with the next one, which swallows a single interrupt.
 *   <li><b>If it is still alive after that, the process exits</b> ({@link WorkerProcessExit}).
 *       Java cannot kill a thread; Docker can replace a process. The container's
 *       {@code restart: unless-stopped} policy brings up a clean worker, which claims the next
 *       job. If the thread did stop, the worker simply carries on polling.
 * </ol>
 *
 * <p>Risk carried by this design, stated plainly: a deadline set too low fails legitimately
 * long scans. The figures in application.yml were set from 30 days of production attempt
 * durations, each well above the observed maximum for its module and above the module's own
 * internal time budget. And: exiting the JVM drops whatever else this worker was doing - with
 * capacity 1 that is nothing; if capacity is ever raised above 1, the exit path needs to wait
 * for (or report) the other in-flight jobs first. Capacity above 1 has a second problem here:
 * this deadline runs from when a job STARTS executing, while central-server's max-run-time
 * backstop runs from when it was CLAIMED, and for a job queued behind another in the same batch
 * those differ by the whole of the earlier job's run - the backstop could reap it early.
 */
@Component
public class JobPollingLoop {

    private static final Logger log = LoggerFactory.getLogger(JobPollingLoop.class);
    private static final ParameterizedTypeReference<List<ClaimedJob>> CLAIMED_JOBS_TYPE =
            new ParameterizedTypeReference<>() {};

    private final RestClient centralServerClient;
    private final ScanModuleRegistry registry;
    private final JobHeartbeatSender heartbeatSender;
    private final String workerId;
    private final int capacity;
    private final JobDeadlines deadlines;
    private final WorkerProcessExit processExit;

    /**
     * Set once the exit path has been taken. In production {@link WorkerProcessExit#exit} never
     * returns, so this is never read as true; it exists so that if an exit ever does return (the
     * injected test double, or a JVM that for some reason refuses to die) this loop still stops
     * claiming work it would then run alongside a known-stuck thread.
     */
    private volatile boolean exiting;

    @Autowired
    public JobPollingLoop(
            RestClient centralServerClient,
            ScanModuleRegistry registry,
            JobHeartbeatSender heartbeatSender,
            String workerId,
            @Value("${bloodhound.worker.capacity:1}") int capacity,
            JobDeadlines deadlines,
            WorkerProcessExit processExit) {
        this.centralServerClient = centralServerClient;
        this.registry = registry;
        this.heartbeatSender = heartbeatSender;
        this.workerId = workerId;
        this.capacity = capacity;
        this.deadlines = deadlines;
        this.processExit = processExit;
    }

    @Scheduled(fixedDelayString = "${bloodhound.poll-interval-ms:5000}")
    public void poll() {
        if (exiting) {
            return;
        }
        List<ClaimedJob> jobs;
        try {
            jobs = centralServerClient
                    .post()
                    .uri("/api/v1/jobs/claim")
                    .body(new ClaimRequest(workerId, capacity, deadlines.largestDeadlineSeconds()))
                    .retrieve()
                    .body(CLAIMED_JOBS_TYPE);
        } catch (Exception e) {
            log.warn("job claim failed: {}", e.getMessage());
            return;
        }
        if (jobs == null || jobs.isEmpty()) {
            return;
        }
        for (ClaimedJob job : jobs) {
            if (exiting) {
                // An earlier job in this batch took the exit path. Whatever is left unstarted
                // stays CLAIMED with no heartbeat and is returned to the queue by the lease
                // reaper - only reachable with capacity above 1.
                return;
            }
            executeAndReport(job);
        }
    }

    private void executeAndReport(ClaimedJob job) {
        log.info("claimed job {} module={} target={}", job.id(), job.moduleType(), job.hostname());
        Optional<ScanModule> module = registry.find(job.moduleType());
        if (module.isEmpty()) {
            reportFailure(job, "no worker module registered for type " + job.moduleType(), List.of(), false);
            return;
        }
        Duration deadline = deadlines.forModule(job.moduleType());
        JobHeartbeatSender.Handle heartbeat = heartbeatSender.start(job.id());
        // The polling thread attaches to the job's capture session too (begin() does that), not
        // just the job thread below: the "starting execution" line and everything abandon() logs
        // about a blown deadline are emitted from here and belong in the job's reported log.
        JobLogCapture.Session capture = JobLogCapture.begin();
        // Guarantees every attempt's captured log has at least one line, even for a module that
        // logs nothing on its own successful happy path (most of them, by this codebase's own
        // sparse-logging convention) - also doubles as the definitive live-verification signal
        // for JobLogCapture/JobLogCaptureAppender's wiring itself.
        log.info("starting execution of {} against {}", job.moduleType(), job.hostname());
        ScanContext context = new ScanContext(job.targetId(), job.hostname(), List.of(), job.payload(), job.id());
        FutureTask<ModuleResult> execution = new FutureTask<>(() -> {
            JobLogCapture.attach(capture);
            try {
                return module.get().execute(context);
            } finally {
                JobLogCapture.detach();
            }
        });
        // A fresh thread per job rather than a long-lived single-thread executor: a job abandoned
        // at its deadline may leave its thread running, and an executor would queue the next job
        // behind that stuck thread - the exact hang this exists to prevent. Daemon so a stuck job
        // thread can never be what keeps a shutting-down JVM alive.
        Thread jobThread = new Thread(execution, "job-" + job.moduleType() + "-" + job.id());
        jobThread.setDaemon(true);
        try {
            jobThread.start();
            ModuleResult result = execution.get(deadline.toNanos(), TimeUnit.NANOSECONDS);
            reportResult(job, result, capture.finish());
        } catch (TimeoutException e) {
            abandon(job, deadline, heartbeat, capture, execution, jobThread);
        } catch (ExecutionException e) {
            Throwable failure = e.getCause();
            if (failure instanceof ScanModuleException moduleFailure) {
                String detail = withCause(moduleFailure);
                log.warn("job {} failed: {}", job.id(), detail);
                reportFailure(job, detail, capture.finish(), moduleFailure instanceof HostUnreachableException);
            } else {
                // Includes Errors (an OutOfMemoryError or StackOverflowError thrown by a module
                // on hostile input): on the job thread they end that thread, not the worker, and
                // are reported like any other unexpected failure. Before the job thread existed
                // they propagated out of this method and the job was left to the lease reaper.
                log.error("job {} failed unexpectedly", job.id(), failure);
                reportFailure(job, "unexpected error: " + failure.getMessage(), capture.finish(), false);
            }
        } catch (InterruptedException e) {
            // The polling thread itself was interrupted - Spring shutting the scheduler down
            // while a job is in flight (SIGTERM on deploy). Stop the job thread and leave the job
            // unreported: its lease expires and the reaper requeues it, the same outcome a
            // SIGTERM mid-job always had.
            log.warn("interrupted while waiting for job {} - worker is shutting down", job.id());
            execution.cancel(true);
            Thread.currentThread().interrupt();
        } finally {
            heartbeat.stop();
            JobLogCapture.detach();
        }
    }

    /**
     * The deadline sequence - see the class javadoc for why each step is where it is. The order
     * is the contract: heartbeat off, interrupt, report, grace, exit.
     */
    private void abandon(
            ClaimedJob job,
            Duration deadline,
            JobHeartbeatSender.Handle heartbeat,
            JobLogCapture.Session capture,
            FutureTask<ModuleResult> execution,
            Thread jobThread) {
        String detail = deadlineExceededDetail(job, deadline);
        log.error("job {} abandoned: {}", job.id(), detail);

        heartbeat.stop();

        // Taken before the interrupt, so it shows where the job was stuck rather than where it
        // is unwinding from. The single most useful thing to have when working out what
        // happened, and gone once the thread unwinds or the process exits - it goes into the
        // job's own reported log (this thread is attached to the capture) as well as stdout.
        log.error("job {} thread was here at its deadline:{}", job.id(), describeStack(jobThread));

        execution.cancel(true);

        reportFailureWithin(job, detail, capture.finish(), deadlines.getReportTimeout());

        if (awaitTermination(jobThread, deadlines.getGrace())) {
            log.warn("job {} thread stopped after being interrupted - worker continues", job.id());
            return;
        }
        String reason = "job " + job.id() + " (" + job.moduleType() + " against " + job.hostname() + ") is still running "
                + deadlines.getGrace().toSeconds() + "s after being interrupted at its deadline - its thread is stuck in "
                + "something uninterruptible, and only ending the process can stop it:" + describeStack(jobThread);
        exiting = true;
        processExit.exit(WorkerProcessExit.STUCK_JOB_EXIT_CODE, reason);
    }

    /**
     * What a user sees on the scan-detail page for this attempt (scan_job_attempts.error_detail)
     * and, once retries are exhausted, for the job. Starts with a fixed phrase so deadline
     * failures can be found with one {@code LIKE 'job deadline exceeded%'} - they deliberately
     * reuse the existing FAILED attempt outcome rather than adding a new one (which would need a
     * CHECK-constraint migration and a frontend type change for no behavioural difference).
     */
    static String deadlineExceededDetail(ClaimedJob job, Duration deadline) {
        return "job deadline exceeded: " + job.moduleType() + " was still running against " + job.hostname()
                + " after " + describe(deadline) + " and was abandoned by the worker";
    }

    private static String describe(Duration duration) {
        long seconds = duration.toSeconds();
        if (seconds >= 60 && seconds % 60 == 0) {
            return (seconds / 60) + " min";
        }
        return duration.toMillis() >= 1000 ? seconds + "s" : duration.toMillis() + "ms";
    }

    private static String describeStack(Thread thread) {
        StackTraceElement[] frames = thread.getStackTrace();
        if (frames.length == 0) {
            return " (thread has already finished)";
        }
        StringBuilder text = new StringBuilder();
        int shown = Math.min(frames.length, 25);
        for (int i = 0; i < shown; i++) {
            text.append("\n    at ").append(frames[i]);
        }
        if (frames.length > shown) {
            text.append("\n    ... ").append(frames.length - shown).append(" more");
        }
        return text.toString();
    }

    /** True if {@code thread} ended within {@code grace}. Interrupts it again every second - see step 4 in the class javadoc. */
    private static boolean awaitTermination(Thread thread, Duration grace) {
        long deadlineNanos = System.nanoTime() + grace.toNanos();
        boolean callerInterrupted = false;
        try {
            while (thread.isAlive()) {
                long remainingMillis = (deadlineNanos - System.nanoTime()) / 1_000_000;
                if (remainingMillis <= 0) {
                    return false;
                }
                thread.interrupt();
                try {
                    thread.join(Math.min(remainingMillis, 1000));
                } catch (InterruptedException e) {
                    // Shutdown racing the grace period: keep waiting it out. Deciding "stuck"
                    // early would exit with the wrong status; the wait is bounded either way.
                    callerInterrupted = true;
                }
            }
            return true;
        } finally {
            if (callerInterrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /**
     * {@link #reportFailure} with a hard upper bound on how long it can take, for the deadline
     * path only: what follows it may be a process exit, and the exit must not be at the mercy
     * of one more network call. Runs on a throwaway daemon thread so that giving up on it costs
     * nothing. If the report does not get through, the heartbeat is already stopped and
     * central-server's lease reaper closes the attempt out as TIMED_OUT_REAPED instead - the
     * attempt is counted either way.
     */
    private void reportFailureWithin(ClaimedJob job, String errorDetail, List<String> logLines, Duration limit) {
        FutureTask<Void> report = new FutureTask<>(() -> reportFailure(job, errorDetail, logLines, false), null);
        Thread reporter = new Thread(report, "job-deadline-report-" + job.id());
        reporter.setDaemon(true);
        reporter.start();
        try {
            report.get(limit.toNanos(), TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            report.cancel(true);
            log.error(
                    "deadline failure report for job {} did not complete within {}s - leaving it to the lease reaper",
                    job.id(),
                    limit.toSeconds());
        } catch (ExecutionException e) {
            log.error("deadline failure report for job {} failed: {}", job.id(), String.valueOf(e.getCause()));
        } catch (InterruptedException e) {
            report.cancel(true);
            Thread.currentThread().interrupt();
        }
    }

    /**
     * ScanModuleException's own message ({@code e.getMessage()}) is deliberately terse ("failed
     * to reach ZAP at ...") - a stable, addressable string for the outer failure, not a dump of
     * the wire-level cause. But that cause (a raw java.io.IOException - could be connection
     * refused, a read timeout, a reset, ...) was previously logged nowhere at all: neither the
     * worker's own log line nor the error_detail persisted to scan_jobs (and shown in the UI)
     * carried it, making a real failure (confirmed live: OWASP ZAP's single shared sidecar
     * pegging CPU under concurrent scan load and timing out its own status-check API) look
     * identical to a dozen other possible causes from the log/UI alone. Appends the cause's own
     * class + message when present so this is diagnosable without shelling into a container.
     */
    private static String withCause(ScanModuleException e) {
        Throwable cause = e.getCause();
        if (cause == null) {
            return e.getMessage();
        }
        return e.getMessage() + " (caused by " + cause.getClass().getSimpleName() + ": " + cause.getMessage() + ")";
    }

    private void reportResult(ClaimedJob job, ModuleResult result, List<String> logLines) {
        try {
            List<FindingPayload> findings = result.findings().stream()
                    .map(f -> new FindingPayload(
                            f.ruleId(),
                            f.severity().name(),
                            f.category().name(),
                            f.title(),
                            f.description(),
                            f.affectedAsset(),
                            f.evidence()))
                    .toList();
            centralServerClient
                    .post()
                    .uri("/api/v1/jobs/{id}/result", job.id())
                    .body(new ResultRequest(workerId, findings, result.rawMetadata(), logLines))
                    .retrieve()
                    .toBodilessEntity();
            log.info("job {} complete, {} finding(s) reported", job.id(), findings.size());
        } catch (RestClientResponseException e) {
            // central-server answered and refused the result. Its result handling is one
            // transaction, so nothing was ingested and the job is still ours: say so now, rather
            // than leaving it to sit until the lease expires and is reaped with no reason and no
            // log (seen live: a duplicate-key error on ingestion turned every attempt of a
            // PORT_SCAN_DEEP job into "lease expired without heartbeat/result" minutes later).
            // Not done for I/O errors, where the result may have landed and only the reply was lost.
            log.error("central-server rejected the result for job {}: {}", job.id(), e.getMessage());
            reportFailure(
                    job,
                    "central-server rejected the result (HTTP " + e.getStatusCode().value() + ") - nothing was ingested",
                    logLines,
                    false);
        } catch (Exception e) {
            log.error("failed to report result for job {}: {}", job.id(), e.getMessage());
        }
    }

    private void reportFailure(ClaimedJob job, String errorDetail, List<String> logLines, boolean confirmedUnreachable) {
        try {
            centralServerClient
                    .post()
                    .uri("/api/v1/jobs/{id}/fail", job.id())
                    .body(new FailRequest(workerId, errorDetail, logLines, confirmedUnreachable))
                    .retrieve()
                    .toBodilessEntity();
        } catch (Exception e) {
            log.error("failed to report failure for job {}: {}", job.id(), e.getMessage());
        }
    }
}
