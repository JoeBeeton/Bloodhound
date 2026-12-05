package org.freedonia.bloodhound.server.scoring;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.freedonia.bloodhound.server.findings.FindingRepository;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * Triage score snapshots (V135: scan_run_id NULL) against a real PostgreSQL with the real Flyway
 * migrations applied: {@link ScoreSnapshotRepository#insertOrCoalesceTriage}'s update-or-insert,
 * every reader of score_snapshots coping with a NULL scan_run_id, the cascades, and the whole
 * dismiss -&gt; recompute -&gt; reopen path through the real repositories.
 *
 * <p><b>Skipped unless {@code BLOODHOUND_TEST_JDBC_URL} is set</b>, same as
 * JobQueueDeadlineSqlIntegrationTest (see there for how to start a disposable Postgres). It
 * migrates the database it is given and inserts rows into it. Never point it at a database whose
 * contents matter.
 */
@EnabledIfEnvironmentVariable(named = "BLOODHOUND_TEST_JDBC_URL", matches = "jdbc:postgresql://.+")
class TriageScoreSnapshotSqlIntegrationTest {

    private static JdbcTemplate jdbc;
    private static ScoreSnapshotRepository snapshots;
    private static FindingRepository findings;
    private static TriageScoreRecalculator recalculator;

    private UUID targetId;
    private UUID runId;
    private String host;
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
        snapshots = new ScoreSnapshotRepository(jdbc, objectMapper);
        findings = new FindingRepository(jdbc, objectMapper);
        recalculator = new TriageScoreRecalculator(
                new ScoreSnapshotService(findings, new RuleWeightRepository(jdbc), snapshots));
    }

    @BeforeEach
    void freshTarget() {
        UUID orgId = UUID.randomUUID();
        targetId = UUID.randomUUID();
        runId = UUID.randomUUID();
        host = "t" + UUID.randomUUID().toString().substring(0, 8) + ".example.com";
        findingNumber = 0;
        jdbc.update("INSERT INTO organizations (id, name, slug) VALUES (?, ?, ?)", orgId, "Org " + orgId, "org-" + orgId);
        jdbc.update(
                "INSERT INTO targets (id, organization_id, hostname, target_type) VALUES (?, ?, ?, 'OWN')",
                targetId, orgId, host);
        jdbc.update("INSERT INTO scan_runs (id, target_id, triggered_by) VALUES (?, ?, 'MANUAL')", runId, targetId);
    }

    private UUID openFinding(String severity) {
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO findings (id, display_id, scan_run_id, target_id, module_type, rule_id, severity, category, "
                        + "title, description, affected_asset, first_detected_scan_run_id, status) "
                        + "VALUES (?, ?, ?, ?, 'TLS_ANALYSIS', 'TLS_CERT_CHAIN_INCOMPLETE', ?, 'TLS', 't', 'd', ?, ?, 'OPEN')",
                id, "bh-" + host + "-" + (++findingNumber), runId, targetId, severity, "a" + findingNumber + "." + host, runId);
        return id;
    }

    private static ScoreResult result(String overall) {
        return new ScoreResult(
                new BigDecimal(overall), "B", Map.of("TLS", new BigDecimal(overall)), Map.of("HIGH", 1L));
    }

    private int rows() {
        return jdbc.queryForObject("SELECT count(*) FROM score_snapshots WHERE target_id = ?", Integer.class, targetId);
    }

    @Test
    void firstTriageSnapshot_isInsertedWithNullScanRunId_andEveryReaderCopes() {
        snapshots.insert(targetId, runId, result("70.00"), result("70.00"));
        snapshots.insertOrCoalesceTriage(targetId, result("80.00"), result("81.00"), 60);

        assertThat(rows()).isEqualTo(2);
        ScoreSnapshot latest = snapshots.findLatest(targetId).orElseThrow();
        assertThat(latest.scanRunId()).isNull();
        assertThat(latest.overallScore()).isEqualByComparingTo("80.00");
        assertThat(latest.tier1OverallScore()).isEqualByComparingTo("81.00");

        assertThat(snapshots.findLatestForTargets(List.of(targetId)).get(targetId).scanRunId()).isNull();
        Instant now = Instant.now();
        List<ScoreSnapshot> history = snapshots.findHistory(targetId, now.minus(1, ChronoUnit.DAYS), now.plusSeconds(5));
        assertThat(history).extracting(ScoreSnapshot::scanRunId).containsExactly(runId, null);
        // One point per UTC day: the day's last snapshot, here the triage one.
        List<ScoreSnapshot> daily =
                snapshots.findDailyHistory(List.of(targetId), null, now.plusSeconds(5)).get(targetId);
        assertThat(daily).hasSize(1);
        assertThat(daily.get(0).overallScore()).isEqualByComparingTo("80.00");
    }

    @Test
    void triageSnapshotWithinWindow_overwritesTheLatestTriageRow_insteadOfAddingOne() {
        snapshots.insertOrCoalesceTriage(targetId, result("80.00"), result("80.00"), 60);
        ScoreSnapshot first = snapshots.findLatest(targetId).orElseThrow();

        snapshots.insertOrCoalesceTriage(targetId, result("85.50"), result("86.50"), 60);

        assertThat(rows()).isEqualTo(1);
        ScoreSnapshot latest = snapshots.findLatest(targetId).orElseThrow();
        assertThat(latest.id()).isEqualTo(first.id());
        assertThat(latest.overallScore()).isEqualByComparingTo("85.50");
        assertThat(latest.tier1OverallScore()).isEqualByComparingTo("86.50");
        assertThat(latest.computedAt()).isAfterOrEqualTo(first.computedAt());
    }

    @Test
    void triageSnapshotOlderThanWindow_isKept_andANewRowIsInserted() {
        snapshots.insertOrCoalesceTriage(targetId, result("80.00"), result("80.00"), 60);
        jdbc.update("UPDATE score_snapshots SET computed_at = now() - interval '2 minutes' WHERE target_id = ?", targetId);

        snapshots.insertOrCoalesceTriage(targetId, result("90.00"), result("90.00"), 60);

        assertThat(rows()).isEqualTo(2);
        assertThat(snapshots.findLatest(targetId).orElseThrow().overallScore()).isEqualByComparingTo("90.00");
    }

    @Test
    void scanRunSnapshot_isNeverOverwritten_evenWhenItIsTheLatestAndRecent() {
        ScoreSnapshot scan = snapshots.insert(targetId, runId, result("70.00"), result("70.00"));

        snapshots.insertOrCoalesceTriage(targetId, result("80.00"), result("80.00"), 60);

        assertThat(rows()).isEqualTo(2);
        ScoreSnapshot stillThere = snapshots.findById(scan.id()).orElseThrow();
        assertThat(stillThere.scanRunId()).isEqualTo(runId);
        assertThat(stillThere.overallScore()).isEqualByComparingTo("70.00");
    }

    @Test
    void triageRowBeforeAScanRow_isNotTheLatest_soTheNextTriageInsertsInsteadOfRewritingHistory() {
        snapshots.insertOrCoalesceTriage(targetId, result("80.00"), result("80.00"), 60);
        jdbc.update("UPDATE score_snapshots SET computed_at = now() - interval '10 seconds' WHERE target_id = ?", targetId);
        snapshots.insert(targetId, runId, result("70.00"), result("70.00"));

        snapshots.insertOrCoalesceTriage(targetId, result("75.00"), result("75.00"), 60);

        assertThat(rows()).isEqualTo(3);
        assertThat(jdbc.queryForList(
                        "SELECT overall_score FROM score_snapshots WHERE target_id = ? ORDER BY computed_at", BigDecimal.class,
                        targetId))
                .usingElementComparator(BigDecimal::compareTo)
                .containsExactly(new BigDecimal("80.00"), new BigDecimal("70.00"), new BigDecimal("75.00"));
    }

    @Test
    void cascades_triageRowsGoWithTheTarget_butNotWithAScanRun() {
        snapshots.insertOrCoalesceTriage(targetId, result("80.00"), result("80.00"), 60);

        jdbc.update("DELETE FROM scan_runs WHERE id = ?", runId);
        assertThat(rows()).isEqualTo(1);

        jdbc.update("DELETE FROM targets WHERE id = ?", targetId);
        assertThat(rows()).isZero();
    }

    @Test
    void dismissThenReopen_throughTheRealRepositories_movesTheLatestScoreBothWays() {
        UUID high = openFinding("HIGH");
        openFinding("LOW");
        new ScoreSnapshotService(findings, new RuleWeightRepository(jdbc), snapshots).computeAndPersist(targetId, runId);
        ScoreSnapshot afterScan = snapshots.findLatest(targetId).orElseThrow();
        assertThat(afterScan.findingCounts().get("HIGH")).isEqualTo(1L);

        assertThat(findings.dismiss(high, "false positive")).isEqualTo(1);
        recalculator.recalculate(targetId);
        ScoreSnapshot afterDismiss = snapshots.findLatest(targetId).orElseThrow();
        assertThat(afterDismiss.scanRunId()).isNull();
        assertThat(afterDismiss.findingCounts().getOrDefault("HIGH", 0L)).isZero();
        assertThat(afterDismiss.overallScore()).isGreaterThan(afterScan.overallScore());

        assertThat(findings.reopen(high)).isEqualTo(1);
        recalculator.recalculate(targetId);
        ScoreSnapshot afterReopen = snapshots.findLatest(targetId).orElseThrow();
        assertThat(afterReopen.findingCounts().get("HIGH")).isEqualTo(1L);
        assertThat(afterReopen.overallScore()).isEqualByComparingTo(afterScan.overallScore());
        // Reopen came within the coalesce window of the dismiss: still one triage row, not two.
        assertThat(rows()).isEqualTo(2);
    }
}
