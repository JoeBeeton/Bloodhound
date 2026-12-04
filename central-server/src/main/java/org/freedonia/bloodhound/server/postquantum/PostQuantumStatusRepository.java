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

    /**
     * Status -> host count per portfolio (the Compare page's portfolio series), pooling the hosts of
     * every member target in one grouped query, keyed by portfolio id; a portfolio with no recent
     * rows is absent.
     *
     * <p>Only targets in {@code organizationId} whose portfolio_id is one of {@code portfolioIds}
     * are read. The caller passes portfolio ids it has already confirmed belong to that
     * organization; the organization filter on targets is a second check, so a target that somehow
     * points at a portfolio of another organization can never contribute.
     *
     * <p>A hostname is counted once per portfolio, from its most recent row: targets are unique per
     * organization by hostname only, so one member can be a subdomain of another (example.com and
     * shop.example.com), and both targets' scans store rows for shop.example.com and anything
     * under it. Rows older than {@code since} are dropped before that choice, as in
     * {@link #countByStatusForTargets}.
     */
    public Map<UUID, Map<String, Integer>> countByStatusForPortfolios(
            UUID organizationId, List<UUID> portfolioIds, Instant since) {
        if (portfolioIds.isEmpty()) {
            return Map.of();
        }
        String placeholders = portfolioIds.stream().map(id -> "?").collect(Collectors.joining(","));
        List<Object> args = new ArrayList<>();
        args.add(organizationId);
        args.addAll(portfolioIds);
        args.add(Timestamp.from(since));
        Map<UUID, Map<String, Integer>> result = new HashMap<>();
        jdbc.query(
                """
                SELECT portfolio_id, status, count(*) AS n FROM (
                    SELECT DISTINCT ON (t.portfolio_id, s.hostname) t.portfolio_id, s.status
                    FROM tls_post_quantum_status s
                    JOIN targets t ON t.id = s.target_id
                    WHERE t.organization_id = ? AND t.portfolio_id IN (%s) AND s.checked_at >= ?
                    ORDER BY t.portfolio_id, s.hostname, s.checked_at DESC, s.target_id
                ) latest
                GROUP BY portfolio_id, status
                """
                        .formatted(placeholders),
                rs -> {
                    result.computeIfAbsent(UUID.fromString(rs.getString("portfolio_id")), id -> new HashMap<>())
                            .put(rs.getString("status"), rs.getInt("n"));
                },
                args.toArray());
        return result;
    }
}
