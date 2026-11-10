package org.freedonia.bloodhound.server.jobqueue;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * The job-queue SQL behind the per-job deadline work, against a real PostgreSQL with the real
 * Flyway migrations applied: the max-run-time reaper, its interaction with heartbeats and with
 * the ordinary lease reaper, and - end to end - how many times a job that hangs every worker it
 * touches can run before it is FAILED for good.
 *
 * <p><b>Skipped unless {@code BLOODHOUND_TEST_JDBC_URL} is set.</b> The queue SQL has never had
 * automated coverage (see ScanJobRepositoryTest's note: it is "exercised for real against the
 * live stack"), and this module's one Testcontainers test cannot start in every development
 * environment (rootless Docker does not forward Testcontainers' random high ports). Rather than
 * add a second test with that problem, this one takes a database from the environment and is
 * skipped without one, so it can be pointed at any disposable Postgres:
 *
 * <pre>
 * docker run -d --rm --name bh-queue-test -e POSTGRES_USER=bloodhound -e POSTGRES_PASSWORD=test \
 *     -e POSTGRES_DB=bloodhound -p 127.0.0.1:5433:5432 postgres:16
 * BLOODHOUND_TEST_JDBC_URL=jdbc:postgresql://127.0.0.1:5433/bloodhound \
 *     BLOODHOUND_TEST_JDBC_USER=bloodhound BLOODHOUND_TEST_JDBC_PASSWORD=test \
 *     ./gradlew :central-server:test --tests '*JobQueueDeadlineSqlIntegrationTest'
 * </pre>
 *
 * <p>It migrates the database it is given and inserts rows into it. Never point it at a
 * database whose contents matter.
 */
@EnabledIfEnvironmentVariable(named = "BLOODHOUND_TEST_JDBC_URL", matches = "jdbc:postgresql://.+")
class JobQueueDeadlineSqlIntegrationTest {

    private static final int LEASE_MINUTES = 5;
    private static final int MAX_RUN_MINUTES = 60;

    private static JdbcTemplate jdbc;
    private static ScanJobRepository jobs;
    private static ScanJobAttemptRepository attempts;

    private UUID targetId;
    private UUID runId;

    @BeforeAll
    static void migrate() {
        DriverManagerDataSource dataSource = new DriverManagerDataSource(
                System.getenv("BLOODHOUND_TEST_JDBC_URL"),
                System.getenv().getOrDefault("BLOODHOUND_TEST_JDBC_USER", "bloodhound"),
                System.getenv().getOrDefault("BLOODHOUND_TEST_JDBC_PASSWORD", "bloodhound"));
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
        jdbc = new JdbcTemplate(dataSource);
        jobs = new ScanJobRepository(jdbc);
        attempts = new ScanJobAttemptRepository(jdbc);
    }

    @BeforeEach
    void freshTargetAndRun() {
        // Earlier tests' jobs must not be claimable by this one's claim() calls.
        jdbc.update("UPDATE scan_jobs SET status = 'CANCELLED' WHERE status IN ('PENDING', 'CLAIMED', 'RUNNING')");
        UUID orgId = UUID.randomUUID();
        targetId = UUID.randomUUID();
        runId = UUID.randomUUID();
        jdbc.update("INSERT INTO organizations (id, name, slug) VALUES (?, ?, ?)", orgId, "Org " + orgId, "org-" + orgId);
        jdbc.update(
                "INSERT INTO targets (id, organization_id, hostname, target_type) VALUES (?, ?, ?, 'COMPETITOR')",
                targetId, orgId, "poison-" + targetId + ".example");
        jdbc.update("INSERT INTO scan_runs (id, target_id, triggered_by) VALUES (?, ?, 'MANUAL')", runId, targetId);
    }

    private UUID newJob(String moduleType) {
        return jobs.insert(runId, targetId, moduleType, "{}").id();
    }

    /** Claims the next job as {@code workerId} and opens its attempt row, the way JobClaimService#claim does. */
    private ScanJob claimAs(String workerId) {
        List<ScanJob> claimed = jobs.claim(workerId, 1, LEASE_MINUTES, List.of("NUCLEI_SCAN"));
        assertThat(claimed).hasSize(1);
        attempts.startAttempt(claimed.get(0).id(), claimed.get(0).attemptCount() + 1, workerId);
        return claimed.get(0);
    }

    private void backdateClaim(UUID jobId, int minutesAgo) {
        jdbc.update("UPDATE scan_jobs SET claimed_at = now() - make_interval(mins => ?) WHERE id = ?", minutesAgo, jobId);
        jdbc.update(
                "UPDATE scan_job_attempts SET started_at = now() - make_interval(mins => ?) "
                        + "WHERE scan_job_id = ? AND outcome IS NULL",
                minutesAgo,
                jobId);
    }

    private void makeDue(UUID jobId) {
        jdbc.update("UPDATE scan_jobs SET run_after = now() - interval '1 second' WHERE id = ?", jobId);
    }

    private ScanJob job(UUID jobId) {
        return jobs.findById(jobId).orElseThrow();
    }

    @Test
    void heartbeatingJob_isNotReapedByTheLeaseReaper_butIsReapedOnceOverTheMaxRunTime() {
        // The original bug in one test: a worker that keeps heartbeating a job it will never
        // finish. The lease reaper is blind to it; the max-run-time reaper is not.
        UUID jobId = newJob("DNS_POSTURE");
        claimAs("stuck-worker");
        backdateClaim(jobId, MAX_RUN_MINUTES + 1);
        assertThat(jobs.heartbeat(jobId, "stuck-worker", LEASE_MINUTES)).isTrue(); // lease is fresh

        assertThat(jobs.reapExpiredLeases()).isEmpty();
        List<ScanJobRepository.ReapedJob> reaped = jobs.reapOverdueJobs(MAX_RUN_MINUTES);

        assertThat(reaped).hasSize(1);
        assertThat(reaped.get(0).jobId()).isEqualTo(jobId);
        assertThat(reaped.get(0).workerId()).isEqualTo("stuck-worker");
        assertThat(reaped.get(0).newStatus()).isEqualTo("PENDING");
        ScanJob after = job(jobId);
        assertThat(after.status()).isEqualTo("PENDING");
        assertThat(after.attemptCount()).isEqualTo(1);
        assertThat(after.claimedBy()).isNull();
        assertThat(after.claimedAt()).isNull();
        assertThat(after.errorDetail()).startsWith("maximum run time exceeded: still claimed after 60 min");
        // The worker that still thinks it owns the job is turned away from here on.
        assertThat(jobs.heartbeat(jobId, "stuck-worker", LEASE_MINUTES)).isFalse();
        assertThat(jobs.fail(jobId, "stuck-worker", "late report", false)).isEmpty();
        assertThat(jobs.complete(jobId, "stuck-worker", "{}")).isFalse();
    }

    @Test
    void legitimatelyLongJob_underTheLimit_isLeftAlone_howeverManyTimesItHeartbeats() {
        // PORT_SCAN_DEEP's worker deadline is 45 minutes; a job 50 minutes in (deadline, grace
        // and a slow report) must still be the worker's.
        UUID jobId = newJob("PORT_SCAN_DEEP");
        claimAs("busy-worker");
        backdateClaim(jobId, 50);
        jobs.heartbeat(jobId, "busy-worker", LEASE_MINUTES);

        assertThat(jobs.reapOverdueJobs(MAX_RUN_MINUTES)).isEmpty();
        assertThat(jobs.reapExpiredLeases()).isEmpty();

        assertThat(job(jobId).status()).isEqualTo("RUNNING");
        assertThat(job(jobId).attemptCount()).isZero();
        assertThat(jobs.complete(jobId, "busy-worker", "{}")).isTrue();
    }

    @Test
    void heartbeat_doesNotMoveClaimedAt_soItCannotExtendTheMaxRunTime() {
        UUID jobId = newJob("DNS_POSTURE");
        claimAs("worker-1");
        backdateClaim(jobId, 30);
        java.time.Instant before = job(jobId).claimedAt();

        jobs.heartbeat(jobId, "worker-1", LEASE_MINUTES);
        jobs.heartbeat(jobId, "worker-1", LEASE_MINUTES);

        assertThat(job(jobId).claimedAt()).isEqualTo(before);
        assertThat(job(jobId).leaseExpiresAt()).isAfter(java.time.Instant.now().plusSeconds(200));
    }

    @Test
    void retriedJob_startsAFreshClock_onItsNextClaim() {
        UUID jobId = newJob("DNS_POSTURE");
        claimAs("worker-1");
        backdateClaim(jobId, MAX_RUN_MINUTES + 5);
        assertThat(jobs.reapOverdueJobs(MAX_RUN_MINUTES)).hasSize(1);
        attempts.completeAttempt(jobId, "TIMED_OUT_REAPED", "x", null);

        claimAs("worker-2");

        // Claimed seconds ago by worker-2: not overdue, even though the job itself is old.
        assertThat(jobs.reapOverdueJobs(MAX_RUN_MINUTES)).isEmpty();
        assertThat(job(jobId).claimedBy()).isEqualTo("worker-2");
    }

    @Test
    void poisonJob_reportedByWorkersAtTheirDeadline_runsThreeTimes_thenIsFailedForGood() {
        // The crash-loop question, traced through the real SQL: each attempt is a worker
        // claiming the job, hitting its deadline and reporting "job deadline exceeded" via the
        // ordinary /fail path (and possibly exiting afterwards - the queue cannot tell).
        UUID jobId = newJob("DNS_POSTURE");
        String detail = "job deadline exceeded: DNS_POSTURE was still running against x after 15 min";

        for (int attempt = 1; attempt <= 3; attempt++) {
            makeDue(jobId); // skip the 30s/120s retry backoff
            ScanJob claimed = claimAs("worker-" + attempt);
            assertThat(claimed.id()).isEqualTo(jobId);
            Optional<String> newStatus = jobs.fail(jobId, "worker-" + attempt, detail, false);
            attempts.completeAttempt(jobId, "FAILED", detail, null);
            assertThat(newStatus).contains(attempt < 3 ? "PENDING" : "FAILED");
        }

        ScanJob terminal = job(jobId);
        assertThat(terminal.status()).isEqualTo("FAILED");
        assertThat(terminal.attemptCount()).isEqualTo(3).isEqualTo(terminal.maxAttempts());
        assertThat(terminal.errorDetail()).startsWith("job deadline exceeded:");
        // A fourth worker - say one that has just restarted - finds nothing to claim.
        makeDue(jobId);
        assertThat(jobs.claim("worker-4", 1, LEASE_MINUTES, List.of("NUCLEI_SCAN"))).isEmpty();
        assertThat(attempts.findByScanJobId(jobId))
                .extracting(ScanJobAttempt::outcome)
                .containsExactly("FAILED", "FAILED", "FAILED");
    }

    @Test
    void poisonJob_whoseWorkersNeverManageToReport_stillRunsOnlyThreeTimes_viaTheReapers() {
        // Worst case for the worker side: every attempt ends with the worker gone and no report
        // (first two: lease simply expires; third: the worker heartbeats forever instead). All
        // three ways of ending an attempt draw from the same attempt_count.
        UUID jobId = newJob("DNS_POSTURE");

        claimAs("worker-1");
        jdbc.update("UPDATE scan_jobs SET lease_expires_at = now() - interval '1 second' WHERE id = ?", jobId);
        assertThat(jobs.reapExpiredLeases()).extracting(ScanJobRepository.ReapedJob::newStatus).containsExactly("PENDING");
        attempts.completeAttempt(jobId, "TIMED_OUT_REAPED", ScanJobRepository.LEASE_EXPIRED_DETAIL, null);

        claimAs("worker-2");
        jdbc.update("UPDATE scan_jobs SET lease_expires_at = now() - interval '1 second' WHERE id = ?", jobId);
        assertThat(jobs.reapExpiredLeases()).extracting(ScanJobRepository.ReapedJob::newStatus).containsExactly("PENDING");
        attempts.completeAttempt(jobId, "TIMED_OUT_REAPED", ScanJobRepository.LEASE_EXPIRED_DETAIL, null);

        claimAs("worker-3");
        backdateClaim(jobId, MAX_RUN_MINUTES + 1);
        jobs.heartbeat(jobId, "worker-3", LEASE_MINUTES);
        List<ScanJobRepository.ReapedJob> last = jobs.reapOverdueJobs(MAX_RUN_MINUTES);

        assertThat(last).extracting(ScanJobRepository.ReapedJob::newStatus).containsExactly("FAILED");
        assertThat(last.get(0).workerId()).isEqualTo("worker-3");
        assertThat(job(jobId).status()).isEqualTo("FAILED");
        assertThat(job(jobId).attemptCount()).isEqualTo(3);
        assertThat(jobs.claim("worker-4", 1, LEASE_MINUTES, List.of("NUCLEI_SCAN"))).isEmpty();
        // Nothing left for either reaper to do to it.
        assertThat(jobs.reapOverdueJobs(MAX_RUN_MINUTES)).isEmpty();
        assertThat(jobs.reapExpiredLeases()).isEmpty();
    }

    @Test
    void reapers_leaveTerminalAndUnclaimedJobsAlone() {
        UUID pending = newJob("DNS_POSTURE");
        UUID complete = jobs.insertComplete(runId, targetId, "WHOIS").id();
        jdbc.update(
                "UPDATE scan_jobs SET claimed_at = now() - interval '5 hours', lease_expires_at = now() - interval '4 hours' "
                        + "WHERE id IN (?, ?)",
                pending,
                complete);

        assertThat(jobs.reapOverdueJobs(MAX_RUN_MINUTES)).isEmpty();
        assertThat(jobs.reapExpiredLeases()).isEmpty();

        assertThat(job(pending).status()).isEqualTo("PENDING");
        assertThat(job(complete).status()).isEqualTo("COMPLETE");
    }

    @Test
    void deadlineFailure_closesTheAttemptRow_withAnOutcomeTheCheckConstraintAccepts() {
        // No new outcome value was added for deadline failures (FAILED via the worker's report,
        // TIMED_OUT_REAPED via the reapers) - this is the constraint that decision avoids
        // touching.
        UUID jobId = newJob("DNS_POSTURE");
        claimAs("worker-1");

        attempts.completeAttempt(jobId, "FAILED", "job deadline exceeded: ...", "log line 1\nlog line 2");

        ScanJobAttempt attempt = attempts.findByScanJobId(jobId).get(0);
        assertThat(attempt.outcome()).isEqualTo("FAILED");
        assertThat(attempt.errorDetail()).startsWith("job deadline exceeded:");
        assertThat(attempt.logOutput()).contains("log line 2");
        assertThat(attempt.endedAt()).isNotNull();
    }
}
