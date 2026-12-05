package org.freedonia.bloodhound.server.scoring;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

/**
 * Append-only for scan-run snapshots: a row with a scan_run_id is only ever inserted, never
 * updated or deleted. The one exception is a triage snapshot (scan_run_id NULL, see
 * {@link #insertOrCoalesceTriage}), which may be overwritten by the next triage recompute for the
 * same target within a short window.
 */
@Repository
public class ScoreSnapshotRepository {

    private final JdbcTemplate jdbc;
    private final ObjectMapper objectMapper;

    public ScoreSnapshotRepository(JdbcTemplate jdbc, ObjectMapper objectMapper) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
    }

    private final RowMapper<ScoreSnapshot> rowMapper = (rs, rowNum) -> new ScoreSnapshot(
            UUID.fromString(rs.getString("id")),
            UUID.fromString(rs.getString("target_id")),
            // NULL on a triage snapshot (see insertOrCoalesceTriage) - no scan run backs it.
            rs.getString("scan_run_id") != null ? UUID.fromString(rs.getString("scan_run_id")) : null,
            rs.getTimestamp("computed_at").toInstant(),
            rs.getBigDecimal("overall_score"),
            rs.getString("grade"),
            readMap(rs.getString("category_scores"), new TypeReference<Map<String, BigDecimal>>() {}),
            readMap(rs.getString("finding_counts"), new TypeReference<Map<String, Long>>() {}),
            rs.getBigDecimal("tier1_overall_score"),
            rs.getString("tier1_grade"),
            readMapOrNull(rs.getString("tier1_category_scores"), new TypeReference<Map<String, BigDecimal>>() {}));

    /** Persists both the full score and the Tier-1-only "fair comparison" score from the same scan run ({@code scanRunId} null for a triage snapshot). */
    public ScoreSnapshot insert(UUID targetId, UUID scanRunId, ScoreResult full, ScoreResult tier1Only) {
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO score_snapshots (id, target_id, scan_run_id, overall_score, grade, category_scores, "
                        + "finding_counts, tier1_overall_score, tier1_grade, tier1_category_scores) "
                        + "VALUES (?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?, ?::jsonb)",
                id,
                targetId,
                scanRunId,
                full.overallScore(),
                full.grade(),
                writeJson(full.categoryScores()),
                writeJson(full.findingCounts()),
                tier1Only.overallScore(),
                tier1Only.grade(),
                writeJson(tier1Only.categoryScores()));
        return findById(id).orElseThrow();
    }

    /**
     * Records the score after a user's triage action (dismiss / accept risk / reopen), which
     * belongs to no scan run: scan_run_id is NULL. If the target's latest snapshot is itself a
     * triage snapshot computed less than {@code coalesceWindowSeconds} ago, that row is
     * overwritten with the new figures and computed_at moves to now, instead of inserting another
     * row - so someone toggling findings (or a bulk dismiss firing one request per finding) adds
     * at most one row per window per target, while the latest row still always holds the score
     * from the newest recompute. A scan-run snapshot is never overwritten: if one is the latest,
     * a new row is inserted. The caller (TriageScoreRecalculator) runs at most one recompute per
     * target at a time, so this update-or-insert does not race with itself.
     */
    public void insertOrCoalesceTriage(UUID targetId, ScoreResult full, ScoreResult tier1Only, long coalesceWindowSeconds) {
        int updated = jdbc.update(
                "UPDATE score_snapshots SET computed_at = now(), overall_score = ?, grade = ?, category_scores = ?::jsonb, "
                        + "finding_counts = ?::jsonb, tier1_overall_score = ?, tier1_grade = ?, tier1_category_scores = ?::jsonb "
                        + "WHERE id = (SELECT id FROM score_snapshots WHERE target_id = ? ORDER BY computed_at DESC LIMIT 1) "
                        + "AND scan_run_id IS NULL AND computed_at > now() - make_interval(secs => ?)",
                full.overallScore(),
                full.grade(),
                writeJson(full.categoryScores()),
                writeJson(full.findingCounts()),
                tier1Only.overallScore(),
                tier1Only.grade(),
                writeJson(tier1Only.categoryScores()),
                targetId,
                (double) coalesceWindowSeconds);
        if (updated == 0) {
            insert(targetId, null, full, tier1Only);
        }
    }

    public Optional<ScoreSnapshot> findById(UUID id) {
        return jdbc.query("SELECT * FROM score_snapshots WHERE id = ?", rowMapper, id).stream()
                .findFirst();
    }

    public List<ScoreSnapshot> findHistory(UUID targetId, Instant from, Instant to) {
        return jdbc.query(
                "SELECT * FROM score_snapshots WHERE target_id = ? AND computed_at >= ? AND computed_at <= ? "
                        + "ORDER BY computed_at ASC",
                rowMapper,
                targetId,
                java.sql.Timestamp.from(from),
                java.sql.Timestamp.from(to));
    }

    /** Most recent snapshot for a target, if any scan has ever completed - used to decorate target list/detail responses. */
    public Optional<ScoreSnapshot> findLatest(UUID targetId) {
        return jdbc.query(
                        "SELECT * FROM score_snapshots WHERE target_id = ? ORDER BY computed_at DESC LIMIT 1",
                        rowMapper,
                        targetId)
                .stream()
                .findFirst();
    }

    /**
     * Same as {@link #findLatest}, batched into one query for a whole page of targets - a
     * performance review found TargetController#list and DashboardController#get both called
     * findLatest once per target in a loop (an N+1 the former's own javadoc already flagged as a
     * "Phase 1 scale" tradeoff worth revisiting). DISTINCT ON (target_id) ... ORDER BY target_id,
     * computed_at DESC is Postgres' idiomatic "latest row per group" - one query, one round trip,
     * regardless of how many targets an org has. Uses the same dynamic IN (...) placeholder
     * pattern SubdomainRepository#markScanned already established in this codebase rather than
     * ANY(?) - plain JdbcTemplate binding of a bare List/array doesn't work with ANY(?) (the
     * Postgres JDBC driver needs an explicit java.sql.Array via Connection.createArrayOf for
     * that), so every other batched-by-id query here follows the same convention.
     */
    public Map<UUID, ScoreSnapshot> findLatestForTargets(List<UUID> targetIds) {
        if (targetIds.isEmpty()) {
            return Map.of();
        }
        String placeholders = targetIds.stream().map(id -> "?").collect(Collectors.joining(","));
        String sql = "SELECT DISTINCT ON (target_id) * FROM score_snapshots WHERE target_id IN (" + placeholders + ") "
                + "ORDER BY target_id, computed_at DESC";
        List<ScoreSnapshot> rows = jdbc.query(sql, rowMapper, targetIds.toArray());
        return rows.stream().collect(Collectors.toMap(ScoreSnapshot::targetId, s -> s));
    }

    /**
     * Each target's last snapshot of every UTC day in the window, oldest first, for all
     * {@code targetIds} in one query. A snapshot is written per scan run - tens a day for a busy
     * target, 2,600+ in 90 days for one prod target - which is far more than a trend line a few
     * hundred pixels wide can show, and shipping every one made the Compare page download several
     * MB per click. {@code from} null means no lower bound ("all time").
     */
    public Map<UUID, List<ScoreSnapshot>> findDailyHistory(List<UUID> targetIds, Instant from, Instant to) {
        if (targetIds.isEmpty()) {
            return Map.of();
        }
        String placeholders = targetIds.stream().map(id -> "?").collect(Collectors.joining(","));
        List<Object> args = new java.util.ArrayList<>(targetIds);
        String sql = "SELECT * FROM (SELECT DISTINCT ON (target_id, (computed_at AT TIME ZONE 'UTC')::date) * "
                + "FROM score_snapshots WHERE target_id IN (" + placeholders + ") AND computed_at <= ?"
                + (from != null ? " AND computed_at >= ?" : "")
                + " ORDER BY target_id, (computed_at AT TIME ZONE 'UTC')::date, computed_at DESC) daily "
                + "ORDER BY target_id, computed_at ASC";
        args.add(java.sql.Timestamp.from(to));
        if (from != null) {
            args.add(java.sql.Timestamp.from(from));
        }
        return jdbc.query(sql, rowMapper, args.toArray()).stream()
                .collect(Collectors.groupingBy(
                        ScoreSnapshot::targetId, java.util.LinkedHashMap::new, Collectors.toList()));
    }

    private <T> T readMap(String json, TypeReference<T> type) {
        try {
            return objectMapper.readValue(json, type);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("failed to deserialize score_snapshots jsonb column", e);
        }
    }

    /** Same as {@link #readMap}, but tolerant of a NULL column - true for tier1_category_scores on any snapshot taken before this was added. */
    private <T> T readMapOrNull(String json, TypeReference<T> type) {
        return json == null ? null : readMap(json, type);
    }

    private String writeJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("failed to serialize score result", e);
        }
    }
}
