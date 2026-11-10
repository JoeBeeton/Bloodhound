package org.freedonia.bloodhound.worker.jobpoll;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.common.scanmodule.ScanTier;
import org.freedonia.bloodhound.worker.jobpoll.dto.ClaimRequest;
import org.freedonia.bloodhound.worker.jobpoll.dto.ClaimedJob;
import org.freedonia.bloodhound.worker.jobpoll.dto.FailRequest;
import org.freedonia.bloodhound.worker.jobpoll.dto.ResultRequest;
import org.freedonia.bloodhound.worker.modules.ScanModuleRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestClient;

/**
 * The per-job deadline: what {@link JobPollingLoop} does when a module is still running when its
 * deadline passes. The headline case is the one the mechanism exists for - a module that blocks
 * forever AND ignores interruption (in production: a regex gone quadratic, a blocking read on a
 * classic socket) - where the loop must report the failure, stop heartbeating, and take the
 * process-exit path, in that order.
 *
 * <p>Deadlines, grace and report timeout are all injected at tens of milliseconds, and the exit
 * is a recording stand-in for {@code System.exit}, so nothing here sleeps for long or kills the
 * test JVM. Every externally visible step appends to {@link #events}, which is how the tests
 * assert on ordering across three threads without racing.
 *
 * <p>Same RestClient mocking approach as JobPollingLoopTest - see its class comment.
 */
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class JobPollingLoopDeadlineTest {

    private static final Duration DEADLINE = Duration.ofMillis(150);
    private static final Duration GRACE = Duration.ofMillis(300);
    private static final Duration REPORT_TIMEOUT = Duration.ofMillis(400);

    private final RestClient centralServerClient = mock(RestClient.class);
    private final JobHeartbeatSender heartbeatSender = mock(JobHeartbeatSender.class);
    private final RestClient.RequestBodyUriSpec uriSpec = mock(RestClient.RequestBodyUriSpec.class);
    private final RestClient.RequestBodySpec preBodySpec = mock(RestClient.RequestBodySpec.class);
    private final RestClient.RequestBodySpec claimBodySpec = mock(RestClient.RequestBodySpec.class);
    private final RestClient.ResponseSpec claimResponseSpec = mock(RestClient.ResponseSpec.class);
    private final RestClient.RequestBodySpec reportBodySpec = mock(RestClient.RequestBodySpec.class);
    private final RestClient.ResponseSpec reportResponseSpec = mock(RestClient.ResponseSpec.class);

    private final UUID jobId = UUID.randomUUID();
    private final List<String> events = new CopyOnWriteArrayList<>();
    private final AtomicReference<FailRequest> failReport = new AtomicReference<>();
    private final AtomicReference<ResultRequest> resultReport = new AtomicReference<>();
    private final AtomicReference<ClaimRequest> claimRequest = new AtomicReference<>();
    private final AtomicReference<Integer> exitStatus = new AtomicReference<>();
    private final AtomicReference<String> exitReason = new AtomicReference<>();
    /** Released in teardown so "blocks forever" stubs do not outlive their test. */
    private final CountDownLatch releaseStuckModules = new CountDownLatch(1);
    private volatile Runnable beforeReportReturns = () -> {};

    @BeforeEach
    void wireCommonStubs() {
        when(centralServerClient.post()).thenReturn(uriSpec);
        when(heartbeatSender.start(any())).thenAnswer(invocation -> {
            events.add("heartbeat-start");
            return (JobHeartbeatSender.Handle) () -> events.add("heartbeat-stop");
        });
        when(uriSpec.uri(any(String.class))).thenReturn(preBodySpec);
        when(uriSpec.uri(any(String.class), any(Object.class))).thenReturn(preBodySpec);
        when(preBodySpec.body(any(ClaimRequest.class))).thenAnswer(invocation -> {
            claimRequest.set(invocation.getArgument(0));
            events.add("claim");
            return claimBodySpec;
        });
        when(claimBodySpec.retrieve()).thenReturn(claimResponseSpec);
        when(preBodySpec.body(any(FailRequest.class))).thenAnswer(invocation -> {
            failReport.set(invocation.getArgument(0));
            return reportBodySpec;
        });
        when(preBodySpec.body(any(ResultRequest.class))).thenAnswer(invocation -> {
            resultReport.set(invocation.getArgument(0));
            return reportBodySpec;
        });
        when(reportBodySpec.retrieve()).thenReturn(reportResponseSpec);
        when(reportResponseSpec.toBodilessEntity()).thenAnswer(invocation -> {
            beforeReportReturns.run();
            events.add("report-sent");
            return ResponseEntity.ok().build();
        });
    }

    @AfterEach
    void releaseStuckThreads() {
        releaseStuckModules.countDown();
    }

    @SuppressWarnings("unchecked")
    private void stubClaimReturns(String moduleType) {
        when(claimResponseSpec.body(any(ParameterizedTypeReference.class)))
                .thenReturn(List.of(new ClaimedJob(
                        jobId, UUID.randomUUID(), "hostile.example", UUID.randomUUID(), moduleType, Map.of())));
    }

    private JobPollingLoop loop(Map<String, Duration> perModule, ScanModule... modules) {
        JobDeadlines deadlines = new JobDeadlines(DEADLINE, perModule, GRACE, REPORT_TIMEOUT);
        WorkerProcessExit recordingExit = (status, reason) -> {
            exitStatus.set(status);
            exitReason.set(reason);
            events.add("exit");
        };
        return new JobPollingLoop(
                centralServerClient, new ScanModuleRegistry(List.of(modules)), heartbeatSender, "worker-1", 1,
                deadlines, recordingExit);
    }

    @FunctionalInterface
    private interface Execution {
        ModuleResult execute(ScanContext context) throws Exception;
    }

    private static ScanModule module(String moduleType, Execution execution) {
        return new ScanModule() {
            @Override
            public String moduleType() {
                return moduleType;
            }

            @Override
            public ScanTier tier() {
                return ScanTier.TIER_1;
            }

            @Override
            public ModuleResult execute(ScanContext context) throws ScanModuleException {
                try {
                    return execution.execute(context);
                } catch (ScanModuleException | RuntimeException e) {
                    throw e;
                } catch (Exception e) {
                    throw new ScanModuleException("stub failed", e);
                }
            }
        };
    }

    /** Blocks until teardown, swallowing every interrupt on the way - the thing Java cannot stop. */
    private ScanModule uninterruptibleModule(String moduleType) {
        return module(moduleType, ctx -> {
            JobLogCapture.record("module: about to block forever");
            while (true) {
                try {
                    if (releaseStuckModules.await(1, TimeUnit.HOURS)) {
                        return new ModuleResult(List.of(), Map.of());
                    }
                } catch (InterruptedException ignored) {
                    events.add("module-ignored-interrupt");
                }
            }
        });
    }

    @Test
    void moduleBlocksForeverIgnoringInterrupts_reportsFailure_stopsHeartbeat_thenExitsTheProcess() {
        stubClaimReturns("DNS_POSTURE");
        JobPollingLoop loop = loop(Map.of(), uninterruptibleModule("DNS_POSTURE"));
        long start = System.nanoTime();

        loop.poll();

        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        // 1. The failure was reported, through the ordinary /fail request, as a deadline failure.
        FailRequest report = failReport.get();
        assertThat(report).isNotNull();
        assertThat(report.workerId()).isEqualTo("worker-1");
        assertThat(report.errorDetail())
                .startsWith("job deadline exceeded: DNS_POSTURE was still running against hostile.example after 150ms");
        assertThat(report.confirmedUnreachable()).isFalse();
        assertThat(resultReport.get()).isNull();
        // 2. The exit path was taken, with the dedicated status.
        assertThat(exitStatus.get()).isEqualTo(WorkerProcessExit.STUCK_JOB_EXIT_CODE);
        assertThat(exitReason.get()).contains(jobId.toString()).contains("uninterruptible");
        // 3. In the required order: heartbeat off before anything else, the module was actually
        //    interrupted, the report went out, and only then the exit.
        assertThat(events.indexOf("heartbeat-stop")).isGreaterThan(events.indexOf("heartbeat-start"));
        assertThat(events.indexOf("heartbeat-stop")).isLessThan(events.indexOf("report-sent"));
        assertThat(events).contains("module-ignored-interrupt");
        assertThat(events.indexOf("report-sent")).isLessThan(events.indexOf("exit"));
        // 4. And promptly: deadline + grace, not a multiple of either.
        assertThat(elapsedMs).isGreaterThanOrEqualTo(DEADLINE.plus(GRACE).toMillis());
        assertThat(elapsedMs).isLessThan(5_000);
    }

    @Test
    void afterTakingTheExitPath_theLoopClaimsNothingMore() {
        // In production exit() never returns. If it ever did, polling on would mean running the
        // next job alongside a thread known to be stuck.
        stubClaimReturns("DNS_POSTURE");
        JobPollingLoop loop = loop(Map.of(), uninterruptibleModule("DNS_POSTURE"));
        loop.poll();
        assertThat(events).contains("exit");
        long claimsBefore = events.stream().filter("claim"::equals).count();

        loop.poll();
        loop.poll();

        assertThat(events.stream().filter("claim"::equals).count()).isEqualTo(claimsBefore);
    }

    @Test
    void jobThatHitsTheDeadline_reportsTheLogLinesCapturedOnBothThreads() {
        // JobLogCapture used to be a plain thread-local on the polling thread. The module now
        // runs on its own thread; its lines, and the polling thread's own lines about the
        // deadline, must all end up in the one report.
        JobLogCaptureInstaller.install();
        stubClaimReturns("DNS_POSTURE");

        loop(Map.of(), uninterruptibleModule("DNS_POSTURE")).poll();

        List<String> logLines = failReport.get().logLines();
        assertThat(logLines).anyMatch(line -> line.contains("module: about to block forever"));
        assertThat(logLines).anyMatch(line -> line.contains("starting execution of DNS_POSTURE against hostile.example"));
        assertThat(logLines).anyMatch(line -> line.contains("abandoned: job deadline exceeded"));
        // The stuck thread's stack at the moment of the deadline - the diagnostic that is
        // otherwise lost when the process exits.
        assertThat(logLines).anyMatch(line -> line.contains("thread was here at its deadline") && line.contains("await"));
    }

    @Test
    void moduleThatHonoursTheInterrupt_isReportedFailed_butTheWorkerDoesNotExit() throws Exception {
        CountDownLatch moduleEnded = new CountDownLatch(1);
        ScanModule interruptible = module("DNS_POSTURE", ctx -> {
            try {
                Thread.sleep(Duration.ofHours(1).toMillis());
                return new ModuleResult(List.of(), Map.of());
            } finally {
                moduleEnded.countDown();
            }
        });
        stubClaimReturns("DNS_POSTURE");
        JobPollingLoop loop = loop(Map.of(), interruptible);

        loop.poll();

        assertThat(failReport.get().errorDetail()).startsWith("job deadline exceeded:");
        assertThat(moduleEnded.await(2, TimeUnit.SECONDS)).isTrue();
        assertThat(events).doesNotContain("exit");
        assertThat(exitStatus.get()).isNull();

        // ...and it is still a working worker: the next poll claims again.
        long claimsBefore = events.stream().filter("claim"::equals).count();
        loop.poll();
        assertThat(events.stream().filter("claim"::equals).count()).isGreaterThan(claimsBefore);
    }

    @Test
    void moduleThatFinishesInsideItsDeadline_isReportedNormally_withItsOwnThreadsLogLines() {
        ScanModule quick = module("DNS_POSTURE", ctx -> {
            JobLogCapture.record("module: quick work done");
            return new ModuleResult(List.of(), Map.of("ok", true));
        });
        stubClaimReturns("DNS_POSTURE");

        loop(Map.of(), quick).poll();

        assertThat(failReport.get()).isNull();
        assertThat(resultReport.get().logLines()).contains("module: quick work done");
        assertThat(events).doesNotContain("exit");
        assertThat(events).containsSubsequence("heartbeat-start", "report-sent", "heartbeat-stop");
    }

    @Test
    void perModuleDeadline_overridesTheDefault() {
        // 150ms default, but this module type is allowed 2s and takes 500ms: it must succeed.
        ScanModule slowButLegitimate = module("NUCLEI_SCAN", ctx -> {
            Thread.sleep(500);
            return new ModuleResult(List.of(), Map.of());
        });
        stubClaimReturns("NUCLEI_SCAN");

        loop(Map.of("NUCLEI_SCAN", Duration.ofSeconds(2)), slowButLegitimate).poll();

        assertThat(failReport.get()).isNull();
        assertThat(resultReport.get()).isNotNull();
        assertThat(events).doesNotContain("exit");
    }

    @Test
    void failureReportThatHangs_cannotHoldUpTheExit() {
        // central-server (or the path to it) stalls on the /fail call. The report is bounded by
        // report-timeout, and the exit still happens; the reaper picks the job up server-side.
        CountDownLatch neverReleased = new CountDownLatch(1);
        beforeReportReturns = () -> {
            try {
                neverReleased.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("report interrupted", e);
            }
        };
        stubClaimReturns("DNS_POSTURE");
        long start = System.nanoTime();

        loop(Map.of(), uninterruptibleModule("DNS_POSTURE")).poll();

        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertThat(events).contains("exit").doesNotContain("report-sent");
        assertThat(events.indexOf("heartbeat-stop")).isLessThan(events.indexOf("exit"));
        assertThat(elapsedMs).isLessThan(5_000);
    }

    @Test
    void claimRequest_carriesTheWorkersLongestDeadline_forCentralServersBackstopCheck() {
        stubClaimReturns("NOOP");

        loop(Map.of("PORT_SCAN_DEEP", Duration.ofMinutes(45))).poll();

        // 45 min + the 300ms grace, in whole seconds.
        assertThat(claimRequest.get().maxJobDeadlineSeconds()).isEqualTo(45 * 60);
    }

    @Test
    void moduleThrowingAnError_isReportedAsAFailure_notLeftForTheLeaseReaper() {
        ScanModule blowsTheStack = module("DNS_POSTURE", ctx -> {
            throw new StackOverflowError("simulated: deeply nested regex group on hostile input");
        });
        stubClaimReturns("DNS_POSTURE");

        loop(Map.of(), blowsTheStack).poll();

        assertThat(failReport.get().errorDetail()).startsWith("unexpected error:").contains("simulated");
        assertThat(events).doesNotContain("exit");
    }
}
