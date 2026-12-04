package org.freedonia.bloodhound.server.findings;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.freedonia.bloodhound.server.eol.EolReleaseCacheRepository;
import org.freedonia.bloodhound.server.fingerprint.FingerprintIngestionService;
import org.freedonia.bloodhound.server.fingerprint.FingerprintRepository;
import org.freedonia.bloodhound.server.scoring.RuleWeightRepository;
import org.freedonia.bloodhound.server.target.TargetRepository;
import org.freedonia.bloodhound.server.vuln.CveLookupCacheRepository;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * {@link DeadHostFindingCloser} against a real PostgreSQL with the real Flyway migrations applied:
 * which hosts count as dead, which of their findings close, what stays open, the removal of their
 * fingerprints and what the correlation schedulers' own queries see afterwards (no flap),
 * idempotence, and what happens when the host comes back and is scanned again.
 *
 * <p><b>Skipped unless {@code BLOODHOUND_TEST_JDBC_URL} is set</b>, for the same reason and in the
 * same way as JobQueueDeadlineSqlIntegrationTest (see there for how to start a disposable
 * Postgres). It migrates the database it is given and inserts rows into it. Never point it at a
 * database whose contents matter.
 */
@EnabledIfEnvironmentVariable(named = "BLOODHOUND_TEST_JDBC_URL", matches = "jdbc:postgresql://.+")
class DeadHostFindingCloserSqlIntegrationTest {

    private static JdbcTemplate jdbc;
    private static DeadHostFindingCloser closer;
    private static ResultIngestionService ingestion;
    private static FindingRepository findings;
    private static FingerprintIngestionService fingerprintIngestion;
    private static CveLookupCacheRepository cveCache;
    private static EolReleaseCacheRepository eolCache;

    private UUID targetId;
    private UUID runId;
    private String root;
    private String old;
    private int findingNumber;

    @BeforeAll
    static void migrate() {
        DriverManagerDataSource dataSource = new DriverManagerDataSource(
                System.getenv("BLOODHOUND_TEST_JDBC_URL"),
                System.getenv().getOrDefault("BLOODHOUND_TEST_JDBC_USER", "bloodhound"),
                System.getenv().getOrDefault("BLOODHOUND_TEST_JDBC_PASSWORD", "bloodhound"));
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
        jdbc = new JdbcTemplate(dataSource);
        ObjectMapper objectMapper = new ObjectMapper();
        FingerprintRepository fingerprints = new FingerprintRepository(jdbc, objectMapper);
        closer = new DeadHostFindingCloser(jdbc, fingerprints, Duration.ofDays(7));
        findings = new FindingRepository(jdbc, objectMapper);
        ingestion = new ResultIngestionService(findings, new RuleWeightRepository(jdbc), new TargetRepository(jdbc));
        fingerprintIngestion = new FingerprintIngestionService(fingerprints);
        cveCache = new CveLookupCacheRepository(jdbc, objectMapper);
        eolCache = new EolReleaseCacheRepository(jdbc);
    }

    @BeforeEach
    void freshTarget() {
        UUID orgId = UUID.randomUUID();
        targetId = UUID.randomUUID();
        runId = UUID.randomUUID();
        root = "t" + UUID.randomUUID().toString().substring(0, 8) + ".example.com";
        old = "old." + root;
        findingNumber = 0;
        jdbc.update("INSERT INTO organizations (id, name, slug) VALUES (?, ?, ?)", orgId, "Org " + orgId, "org-" + orgId);
        jdbc.update(
                "INSERT INTO targets (id, organization_id, hostname, target_type) VALUES (?, ?, ?, 'OWN')",
                targetId, orgId, root);
        jdbc.update("INSERT INTO scan_runs (id, target_id, triggered_by) VALUES (?, ?, 'MANUAL')", runId, targetId);
    }

    /** A subdomain row as SubdomainRepository#upsert leaves it after a definitive non-resolving run. */
    private void deadSubdomain(String hostname, int daysSinceResolved) {
        jdbc.update(
                "INSERT INTO subdomains (target_id, hostname, source, current_ip_addresses, is_active, last_resolved_at) "
                        + "VALUES (?, ?, 'CRTSH', '[]'::jsonb, false, now() - make_interval(days => ?))",
                targetId, hostname, daysSinceResolved);
    }

    private void staleFinding(String hostname, int daysOpen) {
        finding("SUBDOMAIN_ENUM", "SUBDOMAIN_STALE_NOT_RESOLVING", hostname, "OPEN", daysOpen);
    }

    private UUID finding(String module, String rule, String asset) {
        return finding(module, rule, asset, "OPEN", 40);
    }

    private UUID finding(String module, String rule, String asset, String status, int daysOld) {
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO findings (id, display_id, scan_run_id, target_id, module_type, rule_id, severity, category, "
                        + "title, description, affected_asset, first_detected_scan_run_id, status, created_at) "
                        + "VALUES (?, ?, ?, ?, ?, ?, 'HIGH', 'WEB_APP', 't', 'd', ?, ?, ?, now() - make_interval(days => ?))",
                id, "bh-" + root + "-x" + (++findingNumber), runId, targetId, module, rule, asset, runId, status, daysOld);
        return id;
    }

    private static int closed(UUID target, Set<String> hosts) {
        return closer.closeFindingsOnDeadHosts(target, hosts).findingsClosed();
    }

    /** A fingerprints row as FingerprintRepository#upsert writes it. */
    private void fingerprint(String hostname, String technologiesJson) {
        jdbc.update(
                "INSERT INTO fingerprints (target_id, hostname, technologies) VALUES (?, ?, ?::jsonb)",
                targetId, hostname, technologiesJson);
    }

    private List<String> fingerprintedHosts() {
        return jdbc.queryForList(
                "SELECT hostname FROM fingerprints WHERE target_id = ? ORDER BY hostname", String.class, targetId);
    }

    private String status(UUID id) {
        return jdbc.queryForObject("SELECT status FROM findings WHERE id = ?", String.class, id);
    }

    private Map<String, Object> row(UUID id) {
        return jdbc.queryForMap("SELECT status, status_reason, resolved_at FROM findings WHERE id = ?", id);
    }

    @Test
    void deadHost_closesItsScannerFindings_andNothingElse() {
        deadSubdomain(old, 30);
        staleFinding(old, 20);
        UUID stale = jdbc.queryForObject(
                "SELECT id FROM findings WHERE target_id = ? AND rule_id = 'SUBDOMAIN_STALE_NOT_RESOLVING'", UUID.class, targetId);

        Map<String, UUID> closes = new HashMap<>();
        closes.put("nuclei url", finding("NUCLEI_SCAN", "NUCLEI_exposed-panel", "https://" + old + "/admin?x=1"));
        closes.put("nuclei bare", finding("NUCLEI_SCAN", "NUCLEI_tech-detect", "https://" + old));
        closes.put("zap host", finding("ZAP_ACTIVE_SCAN", "ZAP_ALERT_10038", old));
        closes.put("zap cookie", finding("ZAP_ACTIVE_SCAN", "ZAP_ALERT_10010", old + ": sessionid"));
        closes.put("deep port", finding("PORT_SCAN_DEEP", "PORT_UNEXPECTED_OPEN", old + ":8443"));
        closes.put("headers", finding("HTTP_HEADERS", "HTTP_NO_CSP", old.toUpperCase()));
        closes.put("tls", finding("TLS_ANALYSIS", "TLS_WEAK_PROTOCOL_SUPPORTED", old + ": TLSv1"));
        closes.put("exposure", finding("EXPOSURE_CHECKS", "EXPOSURE_ENV_FILE", old + ":443"));
        closes.put("tech cve", finding("CVE_CORRELATION", "TECH_KNOWN_CVE", old + " (nginx)"));
        closes.put("tech eol", finding("EOL_CORRELATION", "TECH_EOL_SOFTWARE_DETECTED", old + " (php 7.4.3)"));
        closes.put("botnet", finding("BOTNET_CORRELATION", "NETWORK_IP_KNOWN_BOTNET_C2", old + " (192.0.2.7)"));

        Map<String, UUID> staysOpen = new HashMap<>();
        staysOpen.put("stale itself", stale);
        staysOpen.put("dangling cname", finding("SUBDOMAIN_TAKEOVER_CHECK", "SUBDOMAIN_DANGLING_CNAME", old));
        staysOpen.put("nuclei takeover", finding("NUCLEI_SCAN", "NUCLEI_azure-takeover-detection", "https://" + old));
        staysOpen.put("dns posture", finding("DNS_POSTURE", "DNS_DMARC_MISSING", "_dmarc." + old));
        staysOpen.put("other host's tech", finding("CVE_CORRELATION", "TECH_KNOWN_CVE", "www." + root + " (nginx)"));
        staysOpen.put("compound", finding("COMPOUND_ANALYSIS", "COMPOUND_X", old));
        staysOpen.put("look-alike", finding("NUCLEI_SCAN", "NUCLEI_x", "https://not-" + old + "/"));
        staysOpen.put("suffix trick", finding("NUCLEI_SCAN", "NUCLEI_x", "https://" + old + ".evil.test/"));
        staysOpen.put("name in path", finding("NUCLEI_SCAN", "NUCLEI_x", "https://cdn.example.net/" + old));
        staysOpen.put("name in query", finding("ZAP_ACTIVE_SCAN", "ZAP_ALERT_1", "https://cdn.example.net/?h=" + old));
        staysOpen.put("deeper host", finding("NUCLEI_SCAN", "NUCLEI_x", "https://a." + old + "/"));
        staysOpen.put("root", finding("NUCLEI_SCAN", "NUCLEI_x", "https://" + root + "/"));
        staysOpen.put("no host", finding("ZAP_ACTIVE_SCAN", "ZAP_ALERT_10010", "sessionid"));

        UUID dismissed = finding("NUCLEI_SCAN", "NUCLEI_dismissed", "https://" + old + "/", "DISMISSED", 40);
        UUID accepted = finding("ZAP_ACTIVE_SCAN", "ZAP_ALERT_accepted", old, "ACCEPTED_RISK", 40);
        UUID dismissedTech = finding("CVE_CORRELATION", "TECH_KNOWN_CVE", old + " (php)", "DISMISSED", 40);

        int closed = closed(targetId, Set.of(old));

        assertThat(closed).isEqualTo(closes.size());
        closes.forEach((label, id) -> {
            Map<String, Object> r = row(id);
            assertThat(r.get("status")).as(label).isEqualTo("RESOLVED");
            assertThat(r.get("status_reason")).as(label).isEqualTo(DeadHostFindings.STATUS_REASON);
            assertThat(r.get("resolved_at")).as(label).isNotNull();
        });
        staysOpen.forEach((label, id) -> assertThat(status(id)).as(label).isEqualTo("OPEN"));
        assertThat(status(dismissed)).isEqualTo("DISMISSED");
        assertThat(status(accepted)).isEqualTo("ACCEPTED_RISK");
        assertThat(status(dismissedTech)).isEqualTo("DISMISSED");

        // Idempotent: nothing left to close, and nothing already closed is touched again.
        Object firstResolvedAt = row(closes.get("tls")).get("resolved_at");
        assertThat(closed(targetId, Set.of(old))).isZero();
        assertThat(row(closes.get("tls")).get("resolved_at")).isEqualTo(firstResolvedAt);
    }

    @Test
    void shortBlip_belowTheGracePeriod_closesNothing() {
        // Resolved two days ago, stale for two days: a blip, however many findings it has.
        deadSubdomain(old, 2);
        staleFinding(old, 2);
        UUID f = finding("NUCLEI_SCAN", "NUCLEI_x", "https://" + old + "/");

        assertThat(closed(targetId, Set.of(old))).isZero();
        assertThat(status(f)).isEqualTo("OPEN");
    }

    @Test
    void longSinceResolved_butOnlyJustReportedStale_closesNothing() {
        // A weekly-or-slower cadence: last resolved 30 days ago, but the first run to see it gone
        // was yesterday. One observation is not enough.
        deadSubdomain(old, 30);
        staleFinding(old, 1);
        UUID f = finding("NUCLEI_SCAN", "NUCLEI_x", "https://" + old + "/");

        assertThat(closed(targetId, Set.of(old))).isZero();
        assertThat(status(f)).isEqualTo("OPEN");
    }

    @Test
    void hostNotSeenNotResolvingThisRun_closesNothing() {
        // Inactive and long stale in the table, but this run did not definitively see it
        // (no DNS answer, a resolver outage, or a failed source): leave it.
        deadSubdomain(old, 30);
        staleFinding(old, 20);
        UUID f = finding("NUCLEI_SCAN", "NUCLEI_x", "https://" + old + "/");

        assertThat(closed(targetId, Set.of("other." + root))).isZero();
        assertThat(status(f)).isEqualTo("OPEN");
    }

    @Test
    void activeRow_orNoOpenStaleFinding_closesNothing() {
        jdbc.update(
                "INSERT INTO subdomains (target_id, hostname, source, current_ip_addresses, is_active, last_resolved_at) "
                        + "VALUES (?, ?, 'CRTSH', '[\"192.0.2.1\"]'::jsonb, true, now() - interval '30 days')",
                targetId, old);
        staleFinding(old, 20);
        String gone = "gone." + root;
        deadSubdomain(gone, 30);
        finding("SUBDOMAIN_ENUM", "SUBDOMAIN_STALE_NOT_RESOLVING", gone, "DISMISSED", 20);
        UUID a = finding("NUCLEI_SCAN", "NUCLEI_x", "https://" + old + "/");
        UUID b = finding("NUCLEI_SCAN", "NUCLEI_x", "https://" + gone + "/");

        assertThat(closed(targetId, Set.of(old, gone))).isZero();
        assertThat(status(a)).isEqualTo("OPEN");
        assertThat(status(b)).isEqualTo("OPEN");
    }

    @Test
    void targetRoot_isNeverTreatedAsADeadHost() {
        deadSubdomain(root, 30);
        staleFinding(root, 20);
        UUID f = finding("NUCLEI_SCAN", "NUCLEI_x", "https://" + root + "/");

        assertThat(closed(targetId, Set.of(root))).isZero();
        assertThat(status(f)).isEqualTo("OPEN");
    }

    @Test
    void otherTargetsFindings_onTheSameHostname_areUntouched() {
        deadSubdomain(old, 30);
        staleFinding(old, 20);
        UUID mine = finding("NUCLEI_SCAN", "NUCLEI_x", "https://" + old + "/");
        UUID myTarget = targetId;
        String deadHost = old;
        freshTarget();
        // The same hostname on another organization's target, where it is not dead.
        UUID theirs = finding("NUCLEI_SCAN", "NUCLEI_x", "https://" + deadHost + "/");

        assertThat(closed(myTarget, Set.of(deadHost))).isEqualTo(1);
        assertThat(status(mine)).isEqualTo("RESOLVED");
        assertThat(status(theirs)).isEqualTo("OPEN");
    }

    @Test
    void hostComesBack_theNextScanReportsItsFindingsAsNewRows() {
        deadSubdomain(old, 30);
        staleFinding(old, 20);
        String asset = "https://" + old + "/admin";
        UUID closedId = finding("NUCLEI_SCAN", "NUCLEI_exposed-panel", asset);
        jdbc.update("UPDATE findings SET scan_scope = ? WHERE id = ?", old, closedId);
        assertThat(closed(targetId, Set.of(old))).isEqualTo(1);

        // The host resolves again, is fanned out, and nuclei reproduces the finding.
        UUID newRun = UUID.randomUUID();
        jdbc.update("INSERT INTO scan_runs (id, target_id, triggered_by) VALUES (?, ?, 'MANUAL')", newRun, targetId);
        ingestion.ingest(newRun, targetId, "NUCLEI_SCAN", old, List.of(new FindingPayload(
                "NUCLEI_exposed-panel", "HIGH", "WEB_APP", "Exposed panel", "d", asset, Map.of())));

        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, status, status_reason, display_id, first_detected_scan_run_id FROM findings "
                        + "WHERE target_id = ? AND rule_id = 'NUCLEI_exposed-panel' ORDER BY created_at",
                targetId);
        assertThat(rows).hasSize(2);
        Map<String, Object> before = rows.get(0);
        Map<String, Object> after = rows.get(1);
        // The closed row keeps its history and reason; the reappearance is a fresh OPEN row with
        // its own display id, first seen in the run that found it again.
        assertThat(before.get("id")).isEqualTo(closedId);
        assertThat(before.get("status")).isEqualTo("RESOLVED");
        assertThat(before.get("status_reason")).isEqualTo(DeadHostFindings.STATUS_REASON);
        assertThat(after.get("status")).isEqualTo("OPEN");
        assertThat(after.get("status_reason")).isNull();
        assertThat(after.get("display_id")).isNotEqualTo(before.get("display_id"));
        assertThat(after.get("first_detected_scan_run_id")).isEqualTo(newRun);
    }

    @Test
    void thousandsOfFindings_closeInOnePass() {
        deadSubdomain(old, 30);
        staleFinding(old, 20);
        jdbc.update(
                "INSERT INTO findings (id, display_id, scan_run_id, target_id, module_type, rule_id, severity, category, "
                        + "title, description, affected_asset, first_detected_scan_run_id) "
                        + "SELECT gen_random_uuid(), 'bh-bulk-' || g, ?, ?, 'NUCLEI_SCAN', 'NUCLEI_t' || g, 'LOW', 'WEB_APP', "
                        + "'t', 'd', 'https://' || ? || '/p' || g, ? FROM generate_series(1, 3000) g",
                runId, targetId, old, runId);
        jdbc.update(
                "INSERT INTO findings (id, display_id, scan_run_id, target_id, module_type, rule_id, severity, category, "
                        + "title, description, affected_asset, first_detected_scan_run_id) "
                        + "SELECT gen_random_uuid(), 'bh-live-' || g, ?, ?, 'NUCLEI_SCAN', 'NUCLEI_t' || g, 'LOW', 'WEB_APP', "
                        + "'t', 'd', 'https://live.' || ? || '/p' || g, ? FROM generate_series(1, 3000) g",
                runId, targetId, root, runId);

        assertThat(closed(targetId, Set.of(old))).isEqualTo(3000);
        assertThat(jdbc.queryForObject(
                        "SELECT count(*) FROM findings WHERE target_id = ? AND status = 'OPEN' AND module_type = 'NUCLEI_SCAN'",
                        Integer.class,
                        targetId))
                .isEqualTo(3000);
    }

    @Test
    void deadHost_losesItsFingerprints_andTheCorrelationSchedulersStopProducingAnythingForIt() {
        deadSubdomain(old, 30);
        staleFinding(old, 20);
        String quiet = "quiet." + root; // dead, fingerprinted, no findings at all
        deadSubdomain(quiet, 30);
        staleFinding(quiet, 20);
        String live = "live." + root;
        fingerprint(old, "[{\"name\": \"nginx\", \"category\": \"WEB_SERVER\", \"version\": \"1.18.0\"}, "
                + "{\"name\": \"PHP\", \"category\": \"LANGUAGE\", \"version\": \"7.4.3\"}]");
        fingerprint(quiet, "[{\"name\": \"nginx\", \"category\": \"WEB_SERVER\", \"version\": \"1.18.0\"}]");
        fingerprint(live, "[{\"name\": \"nginx\", \"category\": \"WEB_SERVER\", \"version\": \"1.18.0\"}]");
        fingerprint(root, "[{\"name\": \"nginx\", \"category\": \"WEB_SERVER\", \"version\": \"1.18.0\"}]");
        // A cached CVE match for that version (shared across targets, so keep any existing row).
        jdbc.update(
                "INSERT INTO cve_lookup_cache (technology_name, version, cve_ids, kev_matches, max_severity) "
                        + "VALUES ('nginx', '1.18.0', '[\"CVE-2021-23017\"]'::jsonb, '[]'::jsonb, 'HIGH') "
                        + "ON CONFLICT (technology_name, version) DO NOTHING");
        UUID cve = finding("CVE_CORRELATION", "TECH_KNOWN_CVE", old + " (nginx)");
        UUID eol = finding("EOL_CORRELATION", "TECH_EOL_SOFTWARE_DETECTED", old + " (PHP)");
        UUID liveCve = finding("CVE_CORRELATION", "TECH_KNOWN_CVE", live + " (nginx)");

        DeadHostFindingCloser.Outcome outcome = closer.closeFindingsOnDeadHosts(targetId, Set.of(old, quiet));

        assertThat(outcome).isEqualTo(new DeadHostFindingCloser.Outcome(2, 2));
        assertThat(fingerprintedHosts()).containsExactlyInAnyOrder(live, root);
        assertThat(row(cve).get("status_reason")).isEqualTo(DeadHostFindings.STATUS_REASON);
        assertThat(status(eol)).isEqualTo("RESOLVED");
        assertThat(status(liveCve)).isEqualTo("OPEN");

        // What the CVE / EOL schedulers read on their next tick: the dead hosts are in neither
        // their input (fingerprints) nor the target's open findings, so this target is not
        // "stale" because of them and nothing is re-created - closed once, stays closed.
        assertThat(cveCache.findMatchedFingerprints())
                .filteredOn(m -> m.targetId().equals(targetId))
                .extracting(m -> m.hostname())
                .containsExactlyInAnyOrder(live, root);
        assertThat(eolCache.findEolCandidates(Set.of("nginx", "PHP")))
                .filteredOn(c -> c.targetId().equals(targetId))
                .extracting(c -> c.hostname())
                .containsExactlyInAnyOrder(live, root);
        Map<UUID, List<OpenFindingKey>> openCve = Map.of(
                targetId, findings.findOpenKeysByModuleForActiveTargets("CVE_CORRELATION").getOrDefault(targetId, List.of()));
        Map<UUID, List<FindingPayload>> producedCve = Map.of(targetId, List.of(
                new FindingPayload("TECH_KNOWN_CVE", "HIGH", "EXPOSURE", "t", "d", live + " (nginx)", Map.of()),
                new FindingPayload("TECH_KNOWN_CVE", "HIGH", "EXPOSURE", "t", "d", root + " (nginx)", Map.of())));
        assertThat(StaleSynthesizedFindings.targetsWithStaleOpenFindings(openCve, producedCve)).isEmpty();

        // Idempotent for fingerprints too.
        assertThat(closer.closeFindingsOnDeadHosts(targetId, Set.of(old, quiet)))
                .isEqualTo(new DeadHostFindingCloser.Outcome(0, 0));
    }

    @Test
    void blip_keepsFingerprints_andRootFingerprintsAreNeverTouched() {
        deadSubdomain(old, 2);
        staleFinding(old, 2);
        deadSubdomain(root, 30);
        staleFinding(root, 20);
        fingerprint(old, "[]");
        fingerprint(root, "[]");

        assertThat(closer.closeFindingsOnDeadHosts(targetId, Set.of(old, root)))
                .isEqualTo(new DeadHostFindingCloser.Outcome(0, 0));
        assertThat(fingerprintedHosts()).containsExactlyInAnyOrder(old, root);
    }

    @Test
    void hostComesBack_theNextFingerprintRunRepopulatesIt_andItsTechFindingsReturnAsNewRows() {
        deadSubdomain(old, 30);
        staleFinding(old, 20);
        fingerprint(old, "[{\"name\": \"nginx\", \"category\": \"WEB_SERVER\", \"version\": \"1.18.0\"}]");
        String asset = old + " (nginx)";
        UUID closedId = finding("CVE_CORRELATION", "TECH_KNOWN_CVE", asset);
        assertThat(closer.closeFindingsOnDeadHosts(targetId, Set.of(old)))
                .isEqualTo(new DeadHostFindingCloser.Outcome(1, 1));
        assertThat(fingerprintedHosts()).isEmpty();

        // The host resolves again, is fanned out, and TECH_FINGERPRINT reports it.
        fingerprintIngestion.ingest(targetId, Map.of("fingerprints", List.of(Map.of(
                "hostname", old,
                "technologies", List.of(Map.of("name", "nginx", "category", "WEB_SERVER", "version", "1.18.0"))))));
        assertThat(fingerprintedHosts()).containsExactly(old);

        // The CVE scheduler's next synthesis of the target produces the finding again.
        UUID newRun = UUID.randomUUID();
        jdbc.update("INSERT INTO scan_runs (id, target_id, triggered_by) VALUES (?, ?, 'CVE_CORRELATION')", newRun, targetId);
        ingestion.ingest(newRun, targetId, "CVE_CORRELATION", null, List.of(new FindingPayload(
                "TECH_KNOWN_CVE", "HIGH", "EXPOSURE", "Known CVE", "d", asset, Map.of())));

        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, status, status_reason, first_detected_scan_run_id FROM findings "
                        + "WHERE target_id = ? AND rule_id = 'TECH_KNOWN_CVE' ORDER BY created_at",
                targetId);
        assertThat(rows).hasSize(2);
        assertThat(rows.get(0).get("id")).isEqualTo(closedId);
        assertThat(rows.get(0).get("status")).isEqualTo("RESOLVED");
        assertThat(rows.get(1).get("status")).isEqualTo("OPEN");
        assertThat(rows.get(1).get("status_reason")).isNull();
        assertThat(rows.get(1).get("first_detected_scan_run_id")).isEqualTo(newRun);
    }
}
