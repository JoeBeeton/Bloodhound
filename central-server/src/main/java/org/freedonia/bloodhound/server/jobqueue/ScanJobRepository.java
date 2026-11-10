package org.freedonia.bloodhound.server.jobqueue;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

/**
 * Owns the scan_jobs queue table, in particular the claim query - the one
 * piece of this whole system where getting the SQL exactly right matters
 * most. See {@link #claim} for the FOR UPDATE SKIP LOCKED mechanics.
 */
@Repository
public class ScanJobRepository {

    /**
     * Unlike every other Tier 2 module, ZAP_ACTIVE_SCAN drives a single shared {@code zap}
     * sidecar container (not scaled per worker replica - see docker-compose.yml), and OWASP ZAP
     * itself is CPU/thread-heavy per concurrent spider+active-scan session. Confirmed live: with
     * 4 worker replicas each independently running their own ZAP_ACTIVE_SCAN job, the zap
     * container pegged at 100%+ CPU and stopped answering even trivial status-check API calls
     * within their 30s timeout, failing every in-flight scan with "failed to reach ZAP". The job
     * queue has no other concept of "this module type shares an external bottleneck" - {@link
     * #claim} caps how many ZAP_ACTIVE_SCAN jobs can be CLAIMED/RUNNING at once, independent of
     * how many workers exist, so scaling workers up for every other module type doesn't also
     * scale up load against the one shared ZAP instance.
     *
     * <p>A live incident re-confirmed this cap was not actually holding: with 3 workers each
     * idle-polling every few seconds, the moment the one ZAP slot freed up, two (sometimes three)
     * of them would independently read "0 currently claimed/running" and each successfully claim
     * a different ZAP_ACTIVE_SCAN row - not a rare one-in-a-million race, but a regular occurrence
     * whenever multiple workers happened to poll within the same narrow window of a slot opening
     * up, and directly reproduced the exact "failed to reach ZAP...request timed out" overload
     * this cap exists to prevent. Root cause: the old query's {@code count(*) < ?} subquery is a
     * plain read against the pre-statement snapshot - it has no way to see another transaction's
     * claim that hasn't committed yet, so two concurrent claim() calls can both legitimately see
     * the slot as free at the same instant. {@link #claim} now serializes the check-and-claim
     * step for ZAP_ACTIVE_SCAN specifically via {@code pg_try_advisory_xact_lock} (see its own
     * comment) so only one transaction can be mid-way through that decision at a time, closing
     * the race rather than merely tolerating it.
     */
    @Value("${bloodhound.zap.max-concurrent-scans:1}")
    private int zapMaxConcurrentScans = 1;

    /**
     * Arbitrary, distinctive key for the advisory lock {@link #claim} takes around the
     * ZAP_ACTIVE_SCAN concurrency check - advisory locks share one global 64-bit keyspace per
     * database (not scoped to a table/row), so this only needs to not collide with some other
     * lock key this codebase might take elsewhere; nothing else currently does.
     */
    private static final long ZAP_CLAIM_LOCK_KEY = 8_782_351_004_411_223L;

    /** Exposes the configured cap so the UI can explain (not just show) a queued ZAP_ACTIVE_SCAN job - see ScansController#queueLimits. */
    public int zapMaxConcurrentScans() {
        return zapMaxConcurrentScans;
    }

    /**
     * Same shared-external-bottleneck shape as ZAP_ACTIVE_SCAN above, for a different resource:
     * GitHub's code-search API is rate-limited to ~10 requests/minute per token, GLOBALLY
     * (not per-target, not per-worker) - unlike every other module type here, which only ever
     * contends with the TARGET's own infrastructure. Default 1 is deliberately conservative
     * given the tiny real budget; raising it is a deployment-level decision, not a code change.
     */
    @Value("${bloodhound.github-secret-search.max-concurrent-scans:1}")
    private int githubSecretSearchMaxConcurrentScans = 1;

    /** Same keyspace-collision-avoidance reasoning as {@link #ZAP_CLAIM_LOCK_KEY} - just needs to be a different arbitrary value. */
    private static final long GITHUB_SECRET_SEARCH_CLAIM_LOCK_KEY = 3_391_006_227_815_904L;

    /**
     * How many jobs of this module type are PENDING, CLAIMED, or RUNNING right now - across
     * EVERY scan_run system-wide, not just one target's own. {@link ScanEtaEstimator} needs this
     * for a module type with a concurrency cap below the worker pool size (currently just
     * ZAP_ACTIVE_SCAN - see this class's own javadoc on why): two different targets' scan_runs
     * each queueing their own ZAP_ACTIVE_SCAN jobs compete for the exact same one global slot, so
     * a per-run job list alone can't see the real queueing delay - a scan_run with 2 ZAP jobs of
     * its own might still be stuck behind 20 more from an entirely different target.
     */
    public int countPendingOrInProgress(String moduleType) {
        Integer count = jdbc.queryForObject(
                "SELECT count(*) FROM scan_jobs WHERE module_type = ? AND status IN ('PENDING', 'CLAIMED', 'RUNNING')",
                Integer.class,
                moduleType);
        return count == null ? 0 : count;
    }

    private static final RowMapper<ScanJob> ROW_MAPPER = (rs, rowNum) -> new ScanJob(
            UUID.fromString(rs.getString("id")),
            UUID.fromString(rs.getString("scan_run_id")),
            UUID.fromString(rs.getString("target_id")),
            rs.getString("module_type"),
            rs.getString("status"),
            rs.getShort("priority"),
            rs.getTimestamp("run_after").toInstant(),
            rs.getString("claimed_by"),
            rs.getTimestamp("claimed_at") != null ? rs.getTimestamp("claimed_at").toInstant() : null,
            rs.getTimestamp("lease_expires_at") != null ? rs.getTimestamp("lease_expires_at").toInstant() : null,
            rs.getInt("attempt_count"),
            rs.getInt("max_attempts"),
            rs.getString("payload"),
            rs.getString("result_metadata"),
            rs.getString("error_detail"),
            rs.getTimestamp("created_at").toInstant());

    private final JdbcTemplate jdbc;

    public ScanJobRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public ScanJob insert(UUID scanRunId, UUID targetId, String moduleType, String payloadJson) {
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO scan_jobs (id, scan_run_id, target_id, module_type, payload) VALUES (?, ?, ?, ?, ?::jsonb)",
                id,
                scanRunId,
                targetId,
                moduleType,
                payloadJson);
        return findById(id).orElseThrow();
    }

    /**
     * Inserts a job already in its terminal COMPLETE state - for scan_runs
     * whose "work" is computed synchronously by central-server itself rather
     * than dispatched to a worker (e.g. VulnerabilityCorrelationScheduler's
     * per-target finding synthesis), where there's no claim/execute/report
     * lifecycle to model, just a bookkeeping row so
     * {@link ScanRunService#checkAndCompleteRun} finds a real terminal job
     * and completes the run/triggers scoring, the same as every other run.
     */
    public ScanJob insertComplete(UUID scanRunId, UUID targetId, String moduleType) {
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO scan_jobs (id, scan_run_id, target_id, module_type, status) VALUES (?, ?, ?, ?, 'COMPLETE')",
                id,
                scanRunId,
                targetId,
                moduleType);
        return findById(id).orElseThrow();
    }

    public Optional<ScanJob> findById(UUID id) {
        return jdbc.query("SELECT * FROM scan_jobs WHERE id = ?", ROW_MAPPER, id).stream()
                .findFirst();
    }

    /**
     * The authorization check for {@link org.freedonia.bloodhound.server.jobqueue.JobLifecycleService#result}
     * - a security review found that endpoint fetched the job via the plain, ownership-blind
     * {@link #findById} and ingested findings/subdomains/fingerprints against its targetId BEFORE
     * ever checking that the caller actually held this job's lease (the {@code claimed_by}/status
     * check only happened at the very end, via {@link #complete}, by which point the ingest had
     * already run). Since {@code workerId} is caller-supplied and every worker shares one
     * {@code WORKER_API_KEY}, that meant anyone holding the key could ingest (including an empty
     * findings list, which {@code FindingReconciler} treats as "resolve every currently-open
     * finding") against ANY org's job by id, real claim or not.
     *
     * <p>{@code FOR UPDATE} - not a plain SELECT - so the row stays locked for the rest of the
     * caller's transaction: nothing else (concurrently, the lease reaper reassigning an
     * expired lease) can change this job's claimed_by/status between this check and the
     * eventual {@link #complete} call, closing the narrower timing race a check-then-later-write
     * without a held lock would still leave open.
     */
    public Optional<ScanJob> findByIdOwnedByForUpdate(UUID id, String workerId) {
        return jdbc.query(
                        "SELECT * FROM scan_jobs WHERE id = ? AND claimed_by = ? "
                                + "AND status IN ('CLAIMED', 'RUNNING') FOR UPDATE",
                        ROW_MAPPER,
                        id,
                        workerId)
                .stream()
                .findFirst();
    }

    /** Same lease check as {@link #findByIdOwnedByForUpdate}, without the row lock - for read-only callers that don't go on to change the job. */
    public Optional<ScanJob> findByIdOwnedBy(UUID id, String workerId) {
        return jdbc.query(
                        "SELECT * FROM scan_jobs WHERE id = ? AND claimed_by = ? AND status IN ('CLAIMED', 'RUNNING')",
                        ROW_MAPPER,
                        id,
                        workerId)
                .stream()
                .findFirst();
    }

    public List<ScanJob> findByScanRunId(UUID scanRunId) {
        return jdbc.query("SELECT * FROM scan_jobs WHERE scan_run_id = ? ORDER BY created_at", ROW_MAPPER, scanRunId);
    }

    /**
     * Whether this run queued any job of a module type in the given set - used by the Targets
     * list to say "last scan: regular / deep" without fetching every job row just to check
     * membership (see ScanRunService#isTier2ModuleType, the single source of truth for which
     * module types count as Tier 2).
     */
    public boolean existsForRunWithModuleTypeIn(UUID scanRunId, List<String> moduleTypes) {
        if (moduleTypes.isEmpty()) {
            return false;
        }
        String placeholders = moduleTypes.stream().map(m -> "?").collect(java.util.stream.Collectors.joining(","));
        Object[] args = new Object[moduleTypes.size() + 1];
        args[0] = scanRunId;
        for (int i = 0; i < moduleTypes.size(); i++) {
            args[i + 1] = moduleTypes.get(i);
        }
        Boolean exists = jdbc.queryForObject(
                "SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE scan_run_id = ? AND module_type IN (" + placeholders + "))",
                Boolean.class,
                args);
        return Boolean.TRUE.equals(exists);
    }

    /**
     * True if this target already has a not-yet-finished job of this module
     * type sitting in the queue (PENDING, CLAIMED, or RUNNING) - used by
     * callers that dispatch on their own fixed schedule (CtMonitorScheduler)
     * to skip enqueuing a redundant duplicate rather than piling another one
     * on top of a job that hasn't been picked up yet. COMPLETE/FAILED don't
     * count - those are finished, a fresh job for the next cycle is exactly
     * the point.
     */
    public boolean existsNonTerminal(UUID targetId, String moduleType) {
        Boolean exists = jdbc.queryForObject(
                "SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE target_id = ? AND module_type = ? "
                        + "AND status IN ('PENDING', 'CLAIMED', 'RUNNING'))",
                Boolean.class,
                targetId,
                moduleType);
        return Boolean.TRUE.equals(exists);
    }

    /**
     * Atomically claims up to {@code capacity} PENDING, due jobs for this
     * worker. The CTE + FOR UPDATE SKIP LOCKED + UPDATE ... RETURNING pattern
     * is a single statement, so it's already atomic without needing an
     * explicit transaction: concurrent callers each lock a disjoint row set
     * (SKIP LOCKED) and only the rows *this* statement locked get updated and
     * returned - no two workers can ever be handed the same job.
     *
     * <p>The ZAP_ACTIVE_SCAN branch additionally gates on {@code pg_try_advisory_xact_lock} - see
     * {@link #ZAP_CLAIM_LOCK_KEY}'s own comment for why a plain {@code count(*) < ?} read isn't
     * enough on its own (a live incident). This lock is non-blocking (a losing caller's WHERE
     * clause just evaluates false for that row, same as failing the count check, so it falls
     * through to whatever non-ZAP job it might otherwise claim rather than stalling) and
     * auto-releases at the end of this statement's implicit transaction, so it adds no contention
     * outside the narrow moment a ZAP_ACTIVE_SCAN row is actually being considered.
     *
     * <p>{@code target_rank} (each target's own PENDING jobs numbered 1, 2, 3... by creation
     * order, via a window function in the {@code ranked} CTE) is ordered ahead of raw {@code
     * created_at} so claiming is fair *across targets*, not just FIFO within one queue - a live
     * incident found this the hard way: two scans triggered a couple of seconds apart (example.co.uk,
     * then example.finance) both queued the same ~50-60 jobs at the same priority, but example.co.uk's
     * Tier 2 fan-out (12+ NUCLEI_SCAN/PORT_SCAN_DEEP/ZAP_ACTIVE_SCAN jobs per subdomain) gave it
     * enough standing inventory to win every single tie against example.finance's very-slightly-newer
     * rows - all 3 workers claimed nothing but example.co.uk jobs for the example.finance scan's entire
     * 16+ minute run, which never advanced past 0/48 while example.co.uk progressed normally. Plain
     * {@code created_at ASC} has no notion of "target" at all, so one target with enough queued
     * work can monopolize every worker for as long as its queue lasts. Ranking by
     * (target_rank, created_at) instead means every target's *oldest* job is preferred over any
     * target's *second*-oldest job - each target gets a turn before any target gets a second turn.
     *
     * <p>{@code target_last_claimed}'s {@code last_claimed_at ASC} is the tie-break used when two
     * targets' rows both land on {@code target_rank = 1} at once - found live, the hard way again,
     * the very next incident after the fix above: {@code target_rank} alone isn't enough when two
     * targets' remaining queues are both down to "one job away from their own rank 1" at the same
     * time, which happens constantly for two large, simultaneously-running scans. The previous
     * tie-break here was {@code sj.created_at ASC} - the job's own fixed insertion timestamp - which
     * sounds like a reasonable "oldest first" rule but is fatal for fairness once two targets are
     * repeatedly tied: example.co.uk's batch of ~60 jobs was inserted a mere 1.6 SECONDS before
     * example.finance's batch of ~48 (both from the same original scan-trigger call, sequential
     * inserts), so example.co.uk's rank-1 job's created_at was *permanently* a hair earlier than
     * example.finance's - not a one-time tie-break but the same fixed ordering winning every single
     * time a worker freed up, for the example.finance scan's entire remaining run (its 11 ZAP_ACTIVE_SCAN
     * jobs sat at 0 attempts the whole time). A job's own created_at can never change, so nothing
     * about that ordering was ever going to self-correct. last_claimed_at instead asks "when did
     * ANY job for this target last get handed to a worker" - the target that's gone longest without
     * being served wins the tie, and after it's served, its own last_claimed_at moves to "now",
     * naturally rotating priority to whichever target is next most overdue. A target with no claim
     * history at all (COALESCE to epoch) sorts first, same as it should. sj.created_at remains the
     * final fallback for the vanishingly rare case two targets' last_claimed_at are identical.
     */
    /**
     * A security review found this never checked {@code targets.authorization_status} at all - a
     * deep scan already queued when Tier 2 authorization is revoked (or the target is retyped
     * away from {@code OWN}) kept right on being claimed and run, since nothing here joined
     * against the target's current state. {@link #cancelNonTerminalTier2ForTarget} handles the
     * already-queued half of that gap; this join is the belt-and-suspenders other half, so even a
     * job this method somehow missed cancelling (a revoke racing a claim) still can't be claimed
     * once the target is no longer {@code OWN}+{@code AUTHORIZED}. Tier 1 module types are
     * unaffected - the {@code NOT IN} branch of the OR short-circuits the join for them.
     */
    public List<ScanJob> claim(String workerId, int capacity, int leaseMinutes, List<String> tier2ModuleTypes) {
        String tier2Placeholders =
                tier2ModuleTypes.stream().map(m -> "?").collect(java.util.stream.Collectors.joining(","));
        String sql =
                """
                WITH ranked AS (
                    SELECT id, row_number() OVER (PARTITION BY target_id ORDER BY created_at ASC) AS target_rank
                    FROM scan_jobs
                    WHERE status = 'PENDING' AND run_after <= now()
                ),
                target_last_claimed AS (
                    SELECT target_id, MAX(claimed_at) AS last_claimed_at
                    FROM scan_jobs
                    WHERE claimed_at IS NOT NULL
                    GROUP BY target_id
                ),
                claimed AS (
                    SELECT sj.id FROM scan_jobs sj
                    JOIN ranked r ON r.id = sj.id
                    JOIN targets t ON t.id = sj.target_id
                    LEFT JOIN target_last_claimed tlc ON tlc.target_id = sj.target_id
                    WHERE sj.status = 'PENDING' AND sj.run_after <= now()
                      AND (
                          sj.module_type != 'ZAP_ACTIVE_SCAN'
                          OR (
                              pg_try_advisory_xact_lock(?)
                              AND (SELECT count(*) FROM scan_jobs WHERE module_type = 'ZAP_ACTIVE_SCAN' AND status IN ('CLAIMED', 'RUNNING')) < ?
                          )
                      )
                      AND (
                          sj.module_type != 'GITHUB_SECRET_SEARCH'
                          OR (
                              pg_try_advisory_xact_lock(?)
                              AND (SELECT count(*) FROM scan_jobs WHERE module_type = 'GITHUB_SECRET_SEARCH' AND status IN ('CLAIMED', 'RUNNING')) < ?
                          )
                      )
                      AND (
                          sj.module_type NOT IN (%s)
                          OR (t.target_type = 'OWN' AND t.authorization_status = 'AUTHORIZED')
                      )
                    ORDER BY sj.priority DESC, r.target_rank ASC,
                             COALESCE(tlc.last_claimed_at, '-infinity'::timestamptz) ASC, sj.created_at ASC
                    LIMIT ?
                    FOR UPDATE OF sj SKIP LOCKED
                )
                UPDATE scan_jobs sj
                SET status = 'CLAIMED', claimed_by = ?, claimed_at = now(),
                    lease_expires_at = now() + make_interval(mins => ?)
                FROM claimed
                WHERE sj.id = claimed.id
                RETURNING sj.*
                """
                        .formatted(tier2Placeholders);
        Object[] args = java.util.stream.Stream.of(
                        java.util.stream.Stream.of(ZAP_CLAIM_LOCK_KEY, zapMaxConcurrentScans),
                        java.util.stream.Stream.of(
                                GITHUB_SECRET_SEARCH_CLAIM_LOCK_KEY, githubSecretSearchMaxConcurrentScans),
                        tier2ModuleTypes.stream(),
                        java.util.stream.Stream.of(capacity, workerId, leaseMinutes))
                .flatMap(s -> s)
                .toArray();
        return jdbc.query(sql, ROW_MAPPER, args);
    }

    /** Returns true iff a matching, still-leased job was found and extended. */
    public boolean heartbeat(UUID id, String workerId, int leaseMinutes) {
        int updated = jdbc.update(
                "UPDATE scan_jobs SET status = CASE WHEN status = 'CLAIMED' THEN 'RUNNING' ELSE status END, "
                        + "lease_expires_at = now() + make_interval(mins => ?) "
                        + "WHERE id = ? AND claimed_by = ? AND status IN ('CLAIMED', 'RUNNING')",
                leaseMinutes,
                id,
                workerId);
        return updated == 1;
    }

    /** Returns true iff a matching claimed job was found and marked COMPLETE. */
    public boolean complete(UUID id, String workerId, String resultMetadataJson) {
        int updated = jdbc.update(
                "UPDATE scan_jobs SET status = 'COMPLETE', result_metadata = ?::jsonb "
                        + "WHERE id = ? AND claimed_by = ? AND status IN ('CLAIMED', 'RUNNING')",
                resultMetadataJson,
                id,
                workerId);
        return updated == 1;
    }

    /**
     * Returns the job's new terminal-or-retry status ("PENDING", "FAILED", or
     * "UNREACHABLE" - the latter when {@code confirmedUnreachable} is true and retries are
     * exhausted, see {@link org.freedonia.bloodhound.common.scanmodule.HostUnreachableException}),
     * or empty if no matching claimed job was found (unknown id / wrong worker / already
     * terminal).
     *
     * <p>A security review found the two {@code UPDATE}s below used to write by {@code id} alone,
     * unlike {@link #complete}'s single guarded {@code UPDATE} - the initial {@code SELECT} did
     * check {@code claimed_by}/status, but nothing stopped the job's state from changing between
     * that read and the later write. Under Postgres read committed, a late {@code fail()} call
     * (holding only the worker key, not even this specific job's current lease) could read a stale
     * CLAIMED/RUNNING row, then block on its own {@code UPDATE} behind {@link #result}'s
     * transaction, and after that one committed COMPLETE, overwrite it back to PENDING/FAILED -
     * requeuing a job that already succeeded and already has findings written. The same shape
     * could overwrite a CANCELLED row from {@link #cancelNonTerminalForRun}. Both {@code UPDATE}s
     * now repeat the identical {@code id = ? AND claimed_by = ? AND status IN (...)} guard the
     * {@code SELECT} used, and a 0-row result (the job moved out from under this call) is treated
     * exactly like "no matching claimed job was found" rather than silently assumed to have
     * applied.
     */
    public Optional<String> fail(UUID id, String workerId, String errorDetail, boolean confirmedUnreachable) {
        Optional<ScanJob> jobOpt = jdbc.query(
                        "SELECT * FROM scan_jobs WHERE id = ? AND claimed_by = ? AND status IN ('CLAIMED', 'RUNNING')",
                        ROW_MAPPER,
                        id,
                        workerId)
                .stream()
                .findFirst();
        if (jobOpt.isEmpty()) {
            return Optional.empty();
        }
        ScanJob job = jobOpt.get();
        int nextAttempt = job.attemptCount() + 1;
        if (nextAttempt < job.maxAttempts()) {
            // Retry backoff: without this, a job that fails fast (e.g. an immediate DNS
            // resolution error) gets reset straight to PENDING and is picked up again on
            // the worker's very next poll cycle (a few seconds later) - all 3 attempts of
            // a doomed-to-fail job then burn through in well under a minute, hammering an
            // already-unreachable target for no benefit. backoffSeconds grows with attempt
            // number (30s, 120s, capped at 300s) - distinct from the lease reaper's own
            // retry path below, which handles jobs that got stuck/timed out rather than
            // ones that explicitly reported failure.
            int updated = jdbc.update(
                    "UPDATE scan_jobs SET status = 'PENDING', claimed_by = NULL, claimed_at = NULL, "
                            + "lease_expires_at = NULL, attempt_count = ?, error_detail = ?, "
                            + "run_after = now() + make_interval(secs => ?) "
                            + "WHERE id = ? AND claimed_by = ? AND status IN ('CLAIMED', 'RUNNING')",
                    nextAttempt,
                    errorDetail,
                    backoffSeconds(nextAttempt),
                    id,
                    workerId);
            return updated == 1 ? Optional.of("PENDING") : Optional.empty();
        }
        // A host confirmed unreachable (DNS resolution failure) is a correct scan outcome, not a
        // failure - still retried the same as any other error above in case it's a transient DNS
        // blip, but once retries are exhausted it lands on its own terminal status so
        // ScanRunService#checkAndCompleteRun can exclude it from PARTIAL_FAILURE.
        String terminalStatus = confirmedUnreachable ? "UNREACHABLE" : "FAILED";
        int updated = jdbc.update(
                "UPDATE scan_jobs SET status = ?, attempt_count = ?, error_detail = ? "
                        + "WHERE id = ? AND claimed_by = ? AND status IN ('CLAIMED', 'RUNNING')",
                terminalStatus,
                nextAttempt,
                errorDetail,
                id,
                workerId);
        return updated == 1 ? Optional.of(terminalStatus) : Optional.empty();
    }

    /**
     * Moves every not-yet-terminal job (PENDING/CLAIMED/RUNNING) of a run to CANCELLED - see
     * ScanRunService#cancel. A job a worker already claimed keeps executing (this queue has no
     * way to interrupt work already handed out), but its eventual {@link #complete}/{@link #fail}
     * report becomes a silent no-op once the job leaves CLAIMED/RUNNING here, since both of those
     * guard on exactly that status set.
     */
    public void cancelNonTerminalForRun(UUID scanRunId) {
        jdbc.update(
                "UPDATE scan_jobs SET status = 'CANCELLED' WHERE scan_run_id = ? AND status IN ('PENDING', 'CLAIMED', 'RUNNING')",
                scanRunId);
    }

    /**
     * A security review found that revoking Tier 2 authorization (or retyping a target away from
     * {@code OWN}) flipped {@code authorization_status} but left any already-queued deep-scan jobs
     * (PORT_SCAN_DEEP/ZAP_ACTIVE_SCAN/NUCLEI_SCAN/BUCKET_BRUTE_FORCE) sitting in the queue exactly
     * as before - {@link #claim} never joined {@code targets.authorization_status} at all, so they
     * would still get picked up and run to completion. Called from
     * {@code TargetAuthorizationController#revoke} and from {@code TargetController#update}'s
     * away-from-{@code OWN} transition, alongside the existing {@code revokeCurrent} call each
     * already makes. A job a worker has already claimed keeps running - same documented limitation
     * {@link #cancelNonTerminalForRun} already has, this queue has no way to interrupt work already
     * handed out - but nothing new gets claimed once this runs, and {@link #claim} below now also
     * refuses these module types server-side regardless of timing.
     */
    public void cancelNonTerminalTier2ForTarget(UUID targetId, List<String> tier2ModuleTypes) {
        if (tier2ModuleTypes.isEmpty()) {
            return;
        }
        String placeholders = tier2ModuleTypes.stream().map(m -> "?").collect(java.util.stream.Collectors.joining(","));
        Object[] args = new Object[tier2ModuleTypes.size() + 1];
        args[0] = targetId;
        for (int i = 0; i < tier2ModuleTypes.size(); i++) {
            args[i + 1] = tier2ModuleTypes.get(i);
        }
        jdbc.update(
                "UPDATE scan_jobs SET status = 'CANCELLED' WHERE target_id = ? "
                        + "AND module_type IN (" + placeholders + ") AND status IN ('PENDING', 'CLAIMED', 'RUNNING')",
                args);
    }

    /** 30s after the 1st failure, 120s after the 2nd, capped at 300s for any later attempt. */
    static int backoffSeconds(int nextAttempt) {
        return switch (nextAttempt) {
            case 1 -> 30;
            case 2 -> 120;
            default -> 300;
        };
    }

    /** One job taken back from a worker by {@link #reapExpiredLeases} or {@link #reapOverdueJobs}. */
    public record ReapedJob(UUID jobId, UUID scanRunId, String newStatus, String workerId) {}

    /** scan_jobs.error_detail / scan_job_attempts.error_detail for a job reaped by {@link #reapExpiredLeases}. */
    public static final String LEASE_EXPIRED_DETAIL = "lease expired without heartbeat/result";

    /**
     * Resets or fails jobs whose lease expired without a heartbeat/result.
     * Returns every reaped job (not just ones that went FAILED) so the caller
     * can close out each one's in-flight attempt row as TIMED_OUT_REAPED
     * regardless of whether it's getting retried or is now terminal.
     */
    public List<ReapedJob> reapExpiredLeases() {
        return reap("lease_expires_at < now()", LEASE_EXPIRED_DETAIL);
    }

    /** error_detail for a job reaped by {@link #reapOverdueJobs} - names the limit so the scan-detail page explains itself. */
    public static String maxRunTimeExceededDetail(int maxRunMinutes) {
        return "maximum run time exceeded: still claimed after " + maxRunMinutes
                + " min, reaped regardless of heartbeats";
    }

    /**
     * Resets or fails jobs that have been held by one worker, in one attempt, for longer than
     * {@code maxRunMinutes} - no matter how recently that worker heartbeated.
     *
     * <p>{@link #reapExpiredLeases} alone cannot catch a job that is stuck rather than dead: a
     * heartbeat extends {@code lease_expires_at} unconditionally (see {@link #heartbeat}), and
     * the worker's heartbeat thread is independent of the thread running the job, so a job
     * blocked forever on a hostile target kept a perfectly fresh lease forever. A security
     * review found exactly that, live-lockable by any tracked domain. Workers now enforce their
     * own per-job deadline (JobPollingLoop in the worker module) and stop heartbeating when it
     * passes, which hands the job back to the ordinary lease reaper within one lease period -
     * this method is the backstop that does not depend on the worker doing any of that
     * correctly: an old worker image, a bug in the deadline path, a worker whose polling thread
     * is itself wedged while its heartbeat thread carries on.
     *
     * <p>"When did this attempt start" is {@code claimed_at}: {@link #claim} sets it, nothing
     * else writes it while the job is CLAIMED/RUNNING (a heartbeat only touches {@code status}
     * and {@code lease_expires_at}), and every path that hands the job back for a retry nulls
     * it, so the next claim starts a fresh clock. It is the same instant as the open
     * scan_job_attempts row's {@code started_at}.
     *
     * <p>Accounting is identical to an expired lease - {@code attempt_count + 1}, PENDING while
     * attempts remain, FAILED once they are used up - so a job that hangs every worker it
     * touches runs {@code max_attempts} times (3) and then stops. The worker that still thinks
     * it holds the job finds out on its next heartbeat or report, both of which are rejected
     * once {@code claimed_by}/{@code status} no longer match.
     *
     * <p>{@code maxRunMinutes} must be longer than the largest per-job deadline any worker is
     * configured with (plus that worker's grace period), or this would reap a legitimately long
     * job out from under a healthy worker - see bloodhound.jobqueue.max-run-minutes in
     * application.yml for how that relationship is kept from drifting.
     */
    public List<ReapedJob> reapOverdueJobs(int maxRunMinutes) {
        return reap(
                "claimed_at < now() - make_interval(mins => ?)", maxRunTimeExceededDetail(maxRunMinutes), maxRunMinutes);
    }

    /**
     * @param overdueCondition a predicate over scan_jobs columns, unqualified. It appears twice
     *     in the statement (once per reference below), so {@code conditionArgs} is bound twice.
     */
    private List<ReapedJob> reap(String overdueCondition, String errorDetail, Object... conditionArgs) {
        // claimed_by is captured via the `expired` CTE *before* the UPDATE runs, since
        // the retry branch nulls the column out - RETURNING alone would only ever see
        // the post-update (already-NULL) value for a retried job, losing which worker
        // actually held it. Same CTE-snapshot-before-UPDATE shape claim() already uses.
        //
        // The status + overdue condition is repeated on the UPDATE's own target row, not just
        // inside the CTE. Without that, the only predicate on the row actually being written was
        // `sj.id = expired.id`: under read committed, a result/fail/heartbeat that committed
        // between the CTE's snapshot and this UPDATE reaching the row would be silently
        // overwritten (a job that had just COMPLETEd reset to PENDING and run again), because
        // the re-check Postgres performs on a concurrently-modified row only re-evaluates
        // predicates on that row. With it repeated, such a row no longer qualifies and is left
        // alone. This was a latent race in the lease reaper from before the max-run-time reaper
        // existed; both now share this statement.
        String sql =
                """
                WITH expired AS (
                    SELECT id, claimed_by FROM scan_jobs
                    WHERE status IN ('CLAIMED', 'RUNNING') AND %1$s
                )
                UPDATE scan_jobs sj
                SET status = CASE WHEN attempt_count + 1 < max_attempts THEN 'PENDING' ELSE 'FAILED' END,
                    claimed_by = CASE WHEN attempt_count + 1 < max_attempts THEN NULL ELSE sj.claimed_by END,
                    claimed_at = CASE WHEN attempt_count + 1 < max_attempts THEN NULL ELSE sj.claimed_at END,
                    lease_expires_at = CASE WHEN attempt_count + 1 < max_attempts THEN NULL ELSE sj.lease_expires_at END,
                    attempt_count = attempt_count + 1,
                    error_detail = ?
                FROM expired
                WHERE sj.id = expired.id
                  AND sj.status IN ('CLAIMED', 'RUNNING') AND %2$s
                RETURNING sj.id, sj.scan_run_id, sj.status, expired.claimed_by AS original_claimed_by
                """
                        .formatted(overdueCondition, qualify(overdueCondition));
        Object[] args = java.util.stream.Stream.of(
                        java.util.Arrays.stream(conditionArgs),
                        java.util.stream.Stream.of((Object) errorDetail),
                        java.util.Arrays.stream(conditionArgs))
                .flatMap(stream -> stream)
                .toArray();
        return jdbc.query(
                sql,
                (rs, rowNum) -> new ReapedJob(
                        UUID.fromString(rs.getString("id")),
                        UUID.fromString(rs.getString("scan_run_id")),
                        rs.getString("status"),
                        rs.getString("original_claimed_by")),
                args);
    }

    /** The two reaper predicates each start with the one scan_jobs column they test; inside the UPDATE that column has to be the target row's ({@code sj.}), not ambiguous with the CTE's. */
    private static String qualify(String overdueCondition) {
        return "sj." + overdueCondition;
    }
}
