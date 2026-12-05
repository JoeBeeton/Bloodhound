package org.freedonia.bloodhound.server.scoring;

import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Recomputes a target's score right after a user dismisses, accepts the risk of, or reopens one
 * of its findings, so the target page, Compare, portfolios and trend charts show the new score
 * without waiting for the next scan run (which only snapshots at its end, see
 * ScanRunService#checkAndCompleteRun).
 *
 * <p>Call only after the status change has been committed. FindingController's status updates
 * are single autocommitted JdbcTemplate statements with no surrounding transaction, so the
 * change is already durable when {@link #recalculate} runs and a scoring failure can never roll
 * it back. A failure here is logged, not thrown: the user's change stands, and the next scan run
 * writes a correct snapshot anyway.
 *
 * <p>At most one recompute per target runs at a time, and requests that arrive while one is
 * running are folded into a single follow-up recompute rather than each running their own. A
 * bulk dismiss fires one request per finding in parallel (TargetDetailPage#triggerBulkDismiss);
 * on a target with tens of thousands of open findings, each recompute reads every open finding,
 * so N parallel recomputes would be N full reads. With this, a burst costs about
 * (burst duration / recompute time) + 1 recomputes. The final score is still correct: a request
 * marks its target dirty only after its own status change committed, and a recompute that starts
 * after the mark reads that change. The thread that is running the recompute keeps going until no
 * mark is left, so every request's change is covered by a recompute that finishes before the last
 * of the burst's requests returns. Requests that only set the mark return at once and hold no
 * database connection while another thread computes.
 *
 * <p>The per-target state lives in this JVM. That is enough because central-server runs as a
 * single instance (see docker-compose.yml). Entries are tiny and bounded by the number of targets
 * ever triaged since startup, so they are never evicted: removing one while a request holds it
 * could let two recomputes for one target run at once and the staler one finish last.
 *
 * <p>Snapshot rows are bounded separately by {@link ScoreSnapshotRepository#insertOrCoalesceTriage}:
 * within {@link #COALESCE_WINDOW_SECONDS} of the last triage snapshot, the row is overwritten
 * instead of a new one being added.
 */
@Component
public class TriageScoreRecalculator {

    private static final Logger log = LoggerFactory.getLogger(TriageScoreRecalculator.class);

    /**
     * A user toggling one finding back and forth adds at most one score_snapshots row per target
     * per this many seconds. The trend charts show one point per day (findDailyHistory), so
     * nothing visible is lost.
     */
    static final long COALESCE_WINDOW_SECONDS = 60;

    private final ScoreSnapshotService scoreSnapshotService;
    private final ConcurrentHashMap<UUID, TargetState> states = new ConcurrentHashMap<>();

    public TriageScoreRecalculator(ScoreSnapshotService scoreSnapshotService) {
        this.scoreSnapshotService = scoreSnapshotService;
    }

    /**
     * Recomputes and persists {@code targetId}'s score, or leaves that to the recompute already
     * running for it. Never throws. The caller must already have checked that the user may
     * change findings of this target.
     */
    public void recalculate(UUID targetId) {
        TargetState state = states.computeIfAbsent(targetId, id -> new TargetState());
        state.dirty.set(true);
        // Re-checked after giving up the running flag: a request that marked dirty just before it
        // was released found running=true and returned, so its change must be picked up here.
        while (state.dirty.get() && state.running.compareAndSet(false, true)) {
            try {
                while (state.dirty.getAndSet(false)) {
                    recomputeOnce(targetId);
                }
            } finally {
                state.running.set(false);
            }
        }
    }

    private void recomputeOnce(UUID targetId) {
        try {
            scoreSnapshotService.computeAndPersistForTriage(targetId, COALESCE_WINDOW_SECONDS);
        } catch (RuntimeException e) {
            log.warn("Score recompute after a finding status change failed for target {}; the next scan run will correct it",
                    targetId, e);
        }
    }

    private static final class TargetState {
        final AtomicBoolean dirty = new AtomicBoolean();
        final AtomicBoolean running = new AtomicBoolean();
    }
}
