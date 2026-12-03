package org.freedonia.bloodhound.server.postquantum;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Owns tls_post_quantum_status (V132): one current-state row per (target, hostname), overwritten
 * by each TLS_ANALYSIS run that assessed the host - see PostQuantumIngestionService. Every read
 * takes a {@code since} cutoff, because a Tier 1 run only reaches a rotating batch of subdomains
 * and a row from months ago says little about the host today.
 */
@Repository
public class PostQuantumStatusRepository {

    /** One stored host. groupName is null unless status is SUPPORTED. */
    public record HostStatus(String hostname, String status, String groupName, Instant checkedAt) {}

    private final JdbcTemplate jdbc;

    public PostQuantumStatusRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void upsert(UUID targetId, String hostname, String status, String groupName) {
        jdbc.update(
                """
                INSERT INTO tls_post_quantum_status (target_id, hostname, status, group_name, checked_at)
                VALUES (?, ?, ?, ?, now())
                ON CONFLICT (target_id, hostname) DO UPDATE
                SET status = EXCLUDED.status, group_name = EXCLUDED.group_name, checked_at = EXCLUDED.checked_at
                """,
                targetId,
                hostname,
                status,
                groupName);
    }

    /** Hosts checked at or after {@code since}, NOT_SUPPORTED first, then by hostname; at most {@code limit}. */
    public List<HostStatus> findRecentByTarget(UUID targetId, Instant since, int limit) {
        return jdbc.query(
                """
                SELECT hostname, status, group_name, checked_at FROM tls_post_quantum_status
                WHERE target_id = ? AND checked_at >= ?
                ORDER BY CASE status WHEN 'NOT_SUPPORTED' THEN 0 WHEN 'NO_TLS13' THEN 1 WHEN 'UNKNOWN' THEN 2 ELSE 3 END,
                         hostname
                LIMIT ?
                """,
                (rs, rowNum) -> new HostStatus(
                        rs.getString("hostname"),
                        rs.getString("status"),
                        rs.getString("group_name"),
                        rs.getTimestamp("checked_at").toInstant()),
                targetId,
                Timestamp.from(since),
                limit);
    }

    /** Status -> host count for hosts checked at or after {@code since}; statuses with no hosts are absent. */
    public Map<String, Integer> countByStatus(UUID targetId, Instant since) {
        Map<String, Integer> counts = new HashMap<>();
        jdbc.query(
                "SELECT status, count(*) AS n FROM tls_post_quantum_status WHERE target_id = ? AND checked_at >= ? GROUP BY status",
                rs -> {
                    counts.put(rs.getString("status"), rs.getInt("n"));
                },
                targetId,
                Timestamp.from(since));
        return counts;
    }

    /**
     * {@link #countByStatus} for several targets in one grouped query (the Compare page), keyed by
     * target id; a target with no recent rows is absent.
     */
    public Map<UUID, Map<String, Integer>> countByStatusForTargets(List<UUID> targetIds, Instant since) {
        if (targetIds.isEmpty()) {
            return Map.of();
        }
        String placeholders = targetIds.stream().map(id -> "?").collect(Collectors.joining(","));
        List<Object> args = new ArrayList<>(targetIds);
        args.add(Timestamp.from(since));
        Map<UUID, Map<String, Integer>> result = new HashMap<>();
        jdbc.query(
                "SELECT target_id, status, count(*) AS n FROM tls_post_quantum_status WHERE target_id IN ("
                        + placeholders + ") AND checked_at >= ? GROUP BY target_id, status",
                rs -> {
                    result.computeIfAbsent(UUID.fromString(rs.getString("target_id")), id -> new HashMap<>())
                            .put(rs.getString("status"), rs.getInt("n"));
                },
                args.toArray());
        return result;
    }
}
