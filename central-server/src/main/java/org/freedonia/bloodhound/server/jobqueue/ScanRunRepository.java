package org.freedonia.bloodhound.server.jobqueue;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class ScanRunRepository {

    private static final RowMapper<ScanRun> ROW_MAPPER = (rs, rowNum) -> new ScanRun(
            UUID.fromString(rs.getString("id")),
            UUID.fromString(rs.getString("target_id")),
            rs.getString("triggered_by"),
            rs.getString("triggered_by_user_id") != null ? UUID.fromString(rs.getString("triggered_by_user_id")) : null,
            rs.getTimestamp("started_at").toInstant(),
            rs.getTimestamp("completed_at") != null ? rs.getTimestamp("completed_at").toInstant() : null,
            rs.getString("status"));

    private final JdbcTemplate jdbc;

    public ScanRunRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<ScanRun> findById(UUID id) {
        return jdbc.query("SELECT * FROM scan_runs WHERE id = ?", ROW_MAPPER, id).stream()
                .findFirst();
    }

    public ScanRun insert(UUID targetId, String triggeredBy, UUID triggeredByUserId) {
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO scan_runs (id, target_id, triggered_by, triggered_by_user_id) VALUES (?, ?, ?, ?)",
                id,
                targetId,
                triggeredBy,
                triggeredByUserId);
        return findById(id).orElseThrow();
    }

    /**
     * No-op if the run isn't currently RUNNING (e.g. a duplicate completion
     * signal from two jobs finishing concurrently) - completion is applied
     * exactly once. Returns whether *this* call was the one that applied it,
     * so callers (scoring) can tell "I completed it" from "someone already
     * did" without a separate read-then-write race.
     */
    /** The scan run immediately prior to a given completion timestamp, for the same target - the "?against=previous" case of the findings diff. */
    public Optional<ScanRun> findPreviousCompleted(UUID targetId, Instant beforeCompletedAt) {
        return jdbc.query(
                        "SELECT * FROM scan_runs WHERE target_id = ? AND completed_at IS NOT NULL AND completed_at < ? "
                                + "ORDER BY completed_at DESC LIMIT 1",
                        ROW_MAPPER,
                        targetId,
                        Timestamp.from(beforeCompletedAt))
                .stream()
                .findFirst();
    }

    /** Most recent started_at among this target's runs of the given trigger type - e.g. used by
     * VulnerabilityCorrelationScheduler to tell "nothing new since I last synthesized CVE findings
     * for this target" from "there's a genuinely newer CVE/KEV match" without re-deriving it from
     * finding rows. Empty means this target has never had a run of that trigger type. */
    public Optional<Instant> findLastStartedAt(UUID targetId, String triggeredBy) {
        return jdbc.query(
                        "SELECT started_at FROM scan_runs WHERE target_id = ? AND triggered_by = ? "
                                + "ORDER BY started_at DESC LIMIT 1",
                        (rs, rowNum) -> rs.getTimestamp("started_at").toInstant(),
                        targetId,
                        triggeredBy)
                .stream()
                .findFirst();
    }

    /** Most recent started_at among this target's runs that queued any of the given (Tier 2)
     * module types - i.e. its last deep scan, manual or scheduled. Deep scans share triggered_by
     * values with Tier 1 runs (MANUAL/SCHEDULED), so this keys off the jobs a run queued instead.
     * Empty means the target has never been deep-scanned. */
    public Optional<Instant> findLastStartedAtWithModule(UUID targetId, java.util.Collection<String> moduleTypes) {
        if (moduleTypes.isEmpty()) {
            return Optional.empty();
        }
        String placeholders = String.join(",", java.util.Collections.nCopies(moduleTypes.size(), "?"));
        Object[] args = new Object[moduleTypes.size() + 1];
        args[0] = targetId;
        int i = 1;
        for (String moduleType : moduleTypes) {
            args[i++] = moduleType;
        }
        return jdbc.query(
                        "SELECT r.started_at FROM scan_runs r WHERE r.target_id = ? AND EXISTS ("
                                + "SELECT 1 FROM scan_jobs j WHERE j.scan_run_id = r.id AND j.module_type IN ("
                                + placeholders + ")) ORDER BY r.started_at DESC LIMIT 1",
                        (rs, rowNum) -> rs.getTimestamp("started_at").toInstant(),
                        args)
                .stream()
                .findFirst();
    }

    private static final RowMapper<OrgScanRun> ORG_RUN_MAPPER =
            (rs, rowNum) -> new OrgScanRun(ROW_MAPPER.mapRow(rs, rowNum), rs.getString("target_hostname"));

    /**
     * Org-wide, cross-target recent scan activity - backs the dashboard's "recent activity" feed
     * and the Scans page's "Recent Scans" list. Excludes CT_CHECK and CVE_CORRELATION: both are
     * background system processes (a ~20-minute crt.sh sweep, a ~35-second NVD/KEV correlation
     * tick), not something a human asked for or would recognize as "a scan" - already excluded
     * from notifications for the same reason (see ScanRunService#notifyScanStarted). Surfacing
     * them here would flood this list with system noise even under correct, working conditions.
     */
    public java.util.List<OrgScanRun> findRecentByOrganization(UUID organizationId, int limit) {
        return findRecentByOrganization(organizationId, null, limit, 0);
    }

    /**
     * Same as the 2-arg overload, plus an optional exact-match status filter and offset
     * pagination - a product review found the Scans page's "Recent Scans" list had no way to
     * narrow past the fixed most-recent-30, despite the underlying data (status, target, time)
     * being exactly what someone diagnosing "did target X's scan actually fail last night" would
     * want to filter by. status intentionally has no server-side default here (unlike, say,
     * FindingRepository's OPEN default) - "recent" already means "any status, most recent first"
     * by design (see this method's own class-level javadoc), so an absent filter should keep
     * meaning that, not silently narrow to one status.
     */
    public java.util.List<OrgScanRun> findRecentByOrganization(UUID organizationId, String status, int limit, int offset) {
        StringBuilder sql = new StringBuilder(
                "SELECT sr.*, t.hostname AS target_hostname FROM scan_runs sr "
                        + "JOIN targets t ON t.id = sr.target_id "
                        + "WHERE t.organization_id = ? AND t.is_active = true "
                        + "AND sr.triggered_by NOT IN ('CT_CHECK', 'CVE_CORRELATION')");
        java.util.List<Object> args = new java.util.ArrayList<>();
        args.add(organizationId);
        if (status != null && !status.isBlank()) {
            sql.append(" AND sr.status = ?");
            args.add(status);
        }
        sql.append(" ORDER BY sr.started_at DESC LIMIT ? OFFSET ?");
        args.add(limit);
        args.add(offset);
        return jdbc.query(sql.toString(), ORG_RUN_MAPPER, args.toArray());
    }

    /** Same filter as {@link #findRecentByOrganization(UUID, String, int, int)}, unpaginated count - lets a caller show "showing N of TOTAL". */
    public int countRecentByOrganization(UUID organizationId, String status) {
        StringBuilder sql = new StringBuilder(
                "SELECT COUNT(*) FROM scan_runs sr JOIN targets t ON t.id = sr.target_id "
                        + "WHERE t.organization_id = ? AND t.is_active = true "
                        + "AND sr.triggered_by NOT IN ('CT_CHECK', 'CVE_CORRELATION')");
        java.util.List<Object> args = new java.util.ArrayList<>();
        args.add(organizationId);
        if (status != null && !status.isBlank()) {
            sql.append(" AND sr.status = ?");
            args.add(status);
        }
        Integer count = jdbc.queryForObject(sql.toString(), Integer.class, args.toArray());
        return count != null ? count : 0;
    }

    /**
     * Every currently-RUNNING scan_run for the org's active targets - backs the /scans/active
     * "what's happening right now" page. Excludes CT_CHECK for the same reason {@link
     * #findRecentByOrganization} does: a ~20-minute background crt.sh sweep renders as a full-size
     * card indistinguishable from a real MANUAL/SCHEDULED scan, and with several targets each on
     * their own sweep cadence, a handful of them land in the RUNNING window simultaneously often
     * enough to bury the scans a human actually cares about. CVE_CORRELATION doesn't need the same
     * exclusion here - it's created already-COMPLETE (see VulnerabilityCorrelationScheduler), so it
     * never has a RUNNING row to filter in the first place.
     */
    public java.util.List<OrgScanRun> findRunningByOrganization(UUID organizationId) {
        return jdbc.query(
                "SELECT sr.*, t.hostname AS target_hostname FROM scan_runs sr "
                        + "JOIN targets t ON t.id = sr.target_id "
                        + "WHERE t.organization_id = ? AND t.is_active = true AND sr.status = 'RUNNING' "
                        + "AND sr.triggered_by != 'CT_CHECK' "
                        + "ORDER BY sr.started_at ASC",
                ORG_RUN_MAPPER,
                organizationId);
    }

    /**
     * Used by {@link ScanAutoScheduler} to avoid enqueuing a second Tier 1
     * scan for a target whose previous cycle is still going. Deliberately
     * excludes CT_CHECK runs: CtMonitorScheduler's lightweight crt.sh-diff
     * sweeps (every 20 min, plus one immediately on every startup) are their
     * own single-job run, independent of - and not in conflict with - a full
     * scan. Found via real testing: without this exclusion, a CT_CHECK that
     * happened to be in flight (e.g. crt.sh being slow, a known recurring
     * flakiness throughout this project) would wrongly block the actual
     * scheduled scan it has nothing to do with.
     */
    public boolean existsRunningForTarget(UUID targetId) {
        Boolean exists = jdbc.queryForObject(
                "SELECT EXISTS(SELECT 1 FROM scan_runs WHERE target_id = ? AND status = 'RUNNING' AND triggered_by != 'CT_CHECK')",
                Boolean.class,
                targetId);
        return Boolean.TRUE.equals(exists);
    }

    /**
     * Most recent scan run for a single target (any status), for the Targets list' "last scan"
     * display - excludes CT_CHECK and CVE_CORRELATION for the same reason {@link
     * #findRecentByOrganization} does: neither is something a human would recognize as "a scan,"
     * and without excluding them a ~20-minute background crt.sh sweep could show as the target's
     * most recent activity instead of the actual last real scan.
     */
    public Optional<ScanRun> findMostRecentByTarget(UUID targetId) {
        return jdbc.query(
                        "SELECT * FROM scan_runs WHERE target_id = ? AND triggered_by NOT IN ('CT_CHECK', 'CVE_CORRELATION') "
                                + "ORDER BY started_at DESC LIMIT 1",
                        ROW_MAPPER,
                        targetId)
                .stream()
                .findFirst();
    }

    public boolean markComplete(UUID id, String status) {
        int rows = jdbc.update(
                "UPDATE scan_runs SET status = ?, completed_at = now() WHERE id = ? AND status = 'RUNNING'",
                status,
                id);
        return rows > 0;
    }
}
