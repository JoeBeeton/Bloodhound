package org.freedonia.bloodhound.server.findings;

import java.sql.Array;
import java.sql.PreparedStatement;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.stream.Collectors;
import org.freedonia.bloodhound.server.fingerprint.FingerprintRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Closes the open findings of hosts that no longer resolve in DNS, as RESOLVED with
 * {@link DeadHostFindings#STATUS_REASON}, and deletes their stored fingerprints. Runs on every SUBDOMAIN_ENUM result (see
 * JobLifecycleService#result), so it also heals hosts that went dark before it existed. What may be
 * closed is decided by {@link DeadHostFindings}; this class owns when a host counts as dead and the
 * SQL.
 *
 * <p>A host counts as dead only when all of these hold, so a DNS blip or a broken resolver closes
 * nothing:
 * <ul>
 *   <li>this run definitively saw it not resolving: SubdomainIngestionService emitted
 *       SUBDOMAIN_STALE_NOT_RESOLVING for it, which it never does for a host whose lookup got no
 *       answer, for a run that looks like a resolver outage, or for a name that never resolved;</li>
 *   <li>its subdomains row is inactive and its last successful resolution (last_resolved_at) is
 *       older than the grace period;</li>
 *   <li>an OPEN stale finding for it was created more than the grace period ago - an open stale
 *       finding is resolved by the first run that sees the host resolve again, so this means it has
 *       been continuously non-resolving across every definitive run since then. Together with the
 *       first point that is at least two definitive non-resolving observations, the grace period
 *       apart, whatever the target's scan cadence;</li>
 *   <li>it is a proper subdomain of the target, never the target's own hostname: the root is in
 *       every Tier 1 and Tier 2 run regardless of liveness, so it already gets normal
 *       reconciliation, and a dead apex is a target-level problem for a person to look at.</li>
 * </ul>
 * The grace period defaults to 7 days ({@code bloodhound.findings.dead-host-grace}): seven daily
 * enumerations at the default cadence, longer than any DNS outage or registrar slip that ought to
 * leave a host's findings alone.
 *
 * <p>At most three statements per call, however many findings or fingerprints the target has:
 * <ol>
 *   <li>one SELECT that finds the dead hosts and, LEFT JOINed, their candidate findings (a
 *       substring pre-filter, deliberately looser than the real test);</li>
 *   <li>one UPDATE of the ids {@link DeadHostFindings#closes} confirms by exact host. It re-checks
 *       status = 'OPEN', so a finding a person dismissed or accepted in the meantime keeps that
 *       decision; DISMISSED and ACCEPTED_RISK rows are never candidates in the first place;</li>
 *   <li>one DELETE of the dead hosts' stored fingerprints, through
 *       {@link FingerprintRepository#deleteHosts} - exactly what FingerprintIngestionService does when
 *       TECH_FINGERPRINT reports a host as having no address. TECH_FINGERPRINT never visits an
 *       inactive host, so without this its last fingerprint stayed forever, and CVE_CORRELATION /
 *       EOL_CORRELATION re-synthesised its TECH_* findings from it on every tick. Deleting the
 *       fingerprints in the same transaction as closing those findings is what stops the flap: after
 *       commit the schedulers neither produce the host's findings (no fingerprint) nor see them as
 *       open-but-not-produced (StaleSynthesizedFindings), so they leave the host alone.</li>
 * </ol>
 * Idempotent: a second run finds nothing open to close and no fingerprint to delete.
 *
 * <p>No notification and no audit-log entry, the same as FindingReconciler's own resolutions:
 * notifications only ever announce new findings (NEW_FINDINGS counts first_detected_scan_run_id),
 * and the audit log records human actions. The status_reason on each row and one INFO log line per
 * call are the trail. If the host comes back, the scanners' next findings on it are inserted as new
 * rows (FindingReconciler only matches OPEN rows), with a new display id and first-seen date, and
 * count towards that run's NEW_FINDINGS notification as any reappearing finding does. Its next
 * TECH_FINGERPRINT result recreates its fingerprints row; its TECH_* findings then come back at the
 * correlation schedulers' next synthesis of the target, which - as for any newly fingerprinted host
 * whose technology is already cached - waits for their cache watermark (see StaleSynthesizedFindings).
 */
@Service
public class DeadHostFindingCloser {

    private static final Logger log = LoggerFactory.getLogger(DeadHostFindingCloser.class);

    /** How many hosts one log line names; the count covers the rest. */
    private static final int LOGGED_HOSTS = 10;

    private static final String MODULE_LIST = DeadHostFindings.ELIGIBLE_MODULES.stream()
            .sorted()
            .map(m -> "'" + m + "'")
            .collect(Collectors.joining(", "));

    /**
     * Dead hosts of one target (one row each even with no candidate finding, so their fingerprints
     * are still removed), LEFT JOINed to their candidate open findings. strpos is only a
     * pre-filter (it also matches not-old.example.com for old.example.com); exact matching is
     * DeadHostFindings#closes. Module names are compile-time constants, inlined.
     */
    static final String CANDIDATES_SQL = """
            WITH dead AS (
                SELECT s.hostname AS stored_hostname, lower(s.hostname) AS hostname
                FROM subdomains s
                JOIN targets t ON t.id = s.target_id
                WHERE s.target_id = ?
                  AND lower(s.hostname) = ANY (?)
                  AND s.is_active = false
                  AND s.last_resolved_at IS NOT NULL
                  AND s.last_resolved_at < ?
                  AND lower(s.hostname) <> lower(t.hostname)
                  AND right(lower(s.hostname), length(t.hostname) + 1) = '.' || lower(t.hostname)
                  AND EXISTS (
                      SELECT 1 FROM findings st
                      WHERE st.target_id = s.target_id
                        AND st.rule_id = 'SUBDOMAIN_STALE_NOT_RESOLVING'
                        AND st.status = 'OPEN'
                        AND lower(st.affected_asset) = lower(s.hostname)
                        AND st.created_at < ?)
            )
            SELECT d.stored_hostname, d.hostname AS dead_host,
                   f.id, f.module_type, f.rule_id, f.affected_asset
            FROM dead d
            LEFT JOIN findings f
                ON f.target_id = ?
               AND f.status = 'OPEN'
               AND f.module_type IN (%s)
               AND strpos(lower(f.affected_asset), d.hostname) > 0
            """.formatted(MODULE_LIST);

    static final String CLOSE_SQL = "UPDATE findings SET status = 'RESOLVED', resolved_at = now(), updated_at = now(), "
            + "status_reason = ? WHERE id = ANY (?) AND status = 'OPEN'";

    private final JdbcTemplate jdbc;
    private final FingerprintRepository fingerprintRepository;
    private final Duration grace;
    private final Clock clock;

    @Autowired
    public DeadHostFindingCloser(
            JdbcTemplate jdbc,
            FingerprintRepository fingerprintRepository,
            @Value("${bloodhound.findings.dead-host-grace:P7D}") Duration grace) {
        this(jdbc, fingerprintRepository, grace, Clock.systemUTC());
    }

    DeadHostFindingCloser(JdbcTemplate jdbc, FingerprintRepository fingerprintRepository, Duration grace, Clock clock) {
        this.jdbc = jdbc;
        this.fingerprintRepository = fingerprintRepository;
        this.grace = grace;
        this.clock = clock;
    }

    /** One row of {@link #CANDIDATES_SQL}; the finding fields are null for a dead host with no candidate. */
    record Candidate(
            String storedHostname, String deadHost, UUID id, String moduleType, String ruleId, String affectedAsset) {}

    /** What one call did. */
    public record Outcome(int findingsClosed, int fingerprintsDeleted) {}

    /**
     * @param nonResolvingHosts the hosts this SUBDOMAIN_ENUM run definitively saw not resolving
     *     (the affected assets of the stale findings it emitted)
     */
    public Outcome closeFindingsOnDeadHosts(UUID targetId, Collection<String> nonResolvingHosts) {
        String[] hosts = nonResolvingHosts.stream()
                .filter(h -> h != null && !h.isBlank())
                .map(DeadHostFindings::normalise)
                .distinct()
                .toArray(String[]::new);
        if (hosts.length == 0) {
            return new Outcome(0, 0);
        }
        Timestamp cutoff = Timestamp.from(clock.instant().minus(grace));

        List<Candidate> rows = jdbc.query(
                con -> {
                    PreparedStatement ps = con.prepareStatement(CANDIDATES_SQL);
                    ps.setObject(1, targetId);
                    ps.setArray(2, con.createArrayOf("text", hosts));
                    ps.setTimestamp(3, cutoff);
                    ps.setTimestamp(4, cutoff);
                    ps.setObject(5, targetId);
                    return ps;
                },
                (rs, rowNum) -> new Candidate(
                        rs.getString("stored_hostname"),
                        rs.getString("dead_host"),
                        rs.getObject("id", UUID.class),
                        rs.getString("module_type"),
                        rs.getString("rule_id"),
                        rs.getString("affected_asset")));
        if (rows.isEmpty()) {
            return new Outcome(0, 0);
        }

        Map<String, String> deadHosts = new LinkedHashMap<>(); // stored form -> normalised form
        Set<UUID> toClose = new LinkedHashSet<>();
        for (Candidate c : rows) {
            deadHosts.putIfAbsent(c.storedHostname(), c.deadHost());
            if (c.id() != null && DeadHostFindings.closes(c.moduleType(), c.ruleId(), c.affectedAsset(), c.deadHost())) {
                toClose.add(c.id());
            }
        }

        int closed = 0;
        if (!toClose.isEmpty()) {
            UUID[] ids = toClose.toArray(UUID[]::new);
            closed = jdbc.update(con -> {
                PreparedStatement ps = con.prepareStatement(CLOSE_SQL);
                ps.setString(1, DeadHostFindings.STATUS_REASON);
                Array idArray = con.createArrayOf("uuid", ids);
                ps.setArray(2, idArray);
                return ps;
            });
        }
        int fingerprintsDeleted = fingerprintRepository.deleteHosts(targetId, deadHosts.keySet());

        if (closed > 0 || fingerprintsDeleted > 0) {
            Set<String> names = new TreeSet<>(deadHosts.values());
            log.info(
                    "target {}: {} host(s) have not resolved in DNS for over {} days - closed {} open finding(s), "
                            + "deleted {} stored fingerprint(s); e.g. {}",
                    targetId,
                    names.size(),
                    grace.toDays(),
                    closed,
                    fingerprintsDeleted,
                    names.stream().limit(LOGGED_HOSTS).toList());
        }
        return new Outcome(closed, fingerprintsDeleted);
    }
}
