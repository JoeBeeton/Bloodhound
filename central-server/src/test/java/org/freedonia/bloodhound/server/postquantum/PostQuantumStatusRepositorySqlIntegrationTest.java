package org.freedonia.bloodhound.server.postquantum;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * {@link PostQuantumStatusRepository#countByStatusForPortfolios} against a real PostgreSQL with
 * the real Flyway migrations applied: pooling across member targets, the cutoff, one count per
 * hostname, and the organization filter.
 *
 * <p><b>Skipped unless {@code BLOODHOUND_TEST_JDBC_URL} is set</b>, for the same reason and in
 * the same way as JobQueueDeadlineSqlIntegrationTest (see there for how to start a disposable
 * Postgres). It migrates the database it is given and inserts rows into it. Never point it at a
 * database whose contents matter.
 */
@EnabledIfEnvironmentVariable(named = "BLOODHOUND_TEST_JDBC_URL", matches = "jdbc:postgresql://.+")
class PostQuantumStatusRepositorySqlIntegrationTest {

    private static JdbcTemplate jdbc;
    private static PostQuantumStatusRepository repository;

    private UUID orgId;
    private UUID otherOrgId;
    private String suffix;

    @BeforeAll
    static void migrate() {
        DriverManagerDataSource dataSource = new DriverManagerDataSource(
                System.getenv("BLOODHOUND_TEST_JDBC_URL"),
                System.getenv().getOrDefault("BLOODHOUND_TEST_JDBC_USER", "bloodhound"),
                System.getenv().getOrDefault("BLOODHOUND_TEST_JDBC_PASSWORD", "bloodhound"));
        Flyway.configure().dataSource(dataSource).locations("classpath:db/migration").load().migrate();
        jdbc = new JdbcTemplate(dataSource);
        repository = new PostQuantumStatusRepository(jdbc);
    }

    @BeforeEach
    void freshOrganizations() {
        orgId = organization();
        otherOrgId = organization();
        // Target hostnames are unique per organization only; a per-test label keeps reruns
        // against the same database apart anyway.
        suffix = "t" + UUID.randomUUID().toString().substring(0, 8) + ".example.com";
    }

    private static UUID organization() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO organizations (id, name, slug) VALUES (?, ?, ?)", id, "Org " + id, "org-" + id);
        return id;
    }

    private static UUID portfolio(UUID organizationId) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO portfolios (id, organization_id, name) VALUES (?, ?, ?)", id, organizationId, "p-" + id);
        return id;
    }

    /** Inserted directly, so a test can set up states the controllers would refuse. */
    private static UUID target(UUID organizationId, String hostname, UUID portfolioId) {
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO targets (id, organization_id, hostname, target_type, portfolio_id) VALUES (?, ?, ?, 'OWN', ?)",
                id, organizationId, hostname, portfolioId);
        return id;
    }

    private void hosts(UUID targetId, String status, int count, String label) {
        for (int i = 0; i < count; i++) {
            repository.upsert(targetId, label + i + "." + suffix, status, null);
        }
    }

    private static void age(UUID targetId, String hostname, Duration age) {
        jdbc.update(
                "UPDATE tls_post_quantum_status SET checked_at = now() - make_interval(secs => ?) WHERE target_id = ? AND hostname = ?",
                (double) age.toSeconds(), targetId, hostname);
    }

    private Map<UUID, Map<String, Integer>> counts(UUID organizationId, List<UUID> portfolioIds) {
        return repository.countByStatusForPortfolios(
                organizationId, portfolioIds, PostQuantumReadiness.cutoff(Instant.now()));
    }

    @Test
    void poolsHostCountsAcrossMembers_hostWeighted() {
        UUID p = portfolio(orgId);
        UUID a = target(orgId, "a." + suffix, p);
        UUID b = target(orgId, "b." + suffix, p);
        hosts(a, "SUPPORTED", 1, "a-yes");
        hosts(a, "NOT_SUPPORTED", 2, "a-no");
        hosts(b, "SUPPORTED", 9, "b-yes");
        hosts(b, "NO_TLS13", 1, "b-old");

        Map<String, Integer> pooled = counts(orgId, List.of(p)).get(p);

        assertThat(pooled).isEqualTo(Map.of("SUPPORTED", 10, "NOT_SUPPORTED", 2, "NO_TLS13", 1));
        // 1 of 3 and 9 of 10 pool to 10 of 13 = 77%, not the 62% average.
        assertThat(PostQuantumReadiness.Counts.from(pooled).readinessPercent()).isEqualTo(77);
    }

    @Test
    void unknownCountedAsCheckedButNotInThePercentage() {
        UUID p = portfolio(orgId);
        UUID a = target(orgId, "a." + suffix, p);
        UUID b = target(orgId, "b." + suffix, p);
        hosts(a, "SUPPORTED", 1, "a-yes");
        hosts(b, "UNKNOWN", 3, "b-unk");

        PostQuantumReadiness.Counts c = PostQuantumReadiness.Counts.from(counts(orgId, List.of(p)).get(p));

        assertThat(c.readinessPercent()).isEqualTo(100);
        assertThat(c.total()).isEqualTo(4);
    }

    @Test
    void rowsOlderThanTheCutoffAreLeftOut() {
        UUID p = portfolio(orgId);
        UUID a = target(orgId, "a." + suffix, p);
        hosts(a, "SUPPORTED", 1, "fresh");
        hosts(a, "NOT_SUPPORTED", 1, "stale");
        age(a, "stale0." + suffix, PostQuantumReadiness.WINDOW.plusDays(1));

        assertThat(counts(orgId, List.of(p)).get(p)).isEqualTo(Map.of("SUPPORTED", 1));
    }

    @Test
    void portfolioWithNoRecentRows_absent() {
        UUID empty = portfolio(orgId);
        target(orgId, "a." + suffix, empty);
        UUID allStale = portfolio(orgId);
        UUID b = target(orgId, "b." + suffix, allStale);
        hosts(b, "SUPPORTED", 1, "old");
        age(b, "old0." + suffix, PostQuantumReadiness.WINDOW.plusDays(1));

        assertThat(counts(orgId, List.of(empty, allStale))).isEmpty();
    }

    @Test
    void severalPortfoliosInOneQuery_keptApart_nonMembersIgnored() {
        UUID p1 = portfolio(orgId);
        UUID p2 = portfolio(orgId);
        hosts(target(orgId, "a." + suffix, p1), "SUPPORTED", 2, "a");
        hosts(target(orgId, "b." + suffix, p2), "NOT_SUPPORTED", 3, "b");
        // Same organization, in no portfolio.
        hosts(target(orgId, "c." + suffix, null), "NOT_SUPPORTED", 5, "c");

        Map<UUID, Map<String, Integer>> result = counts(orgId, List.of(p1, p2));

        assertThat(result).isEqualTo(Map.of(p1, Map.of("SUPPORTED", 2), p2, Map.of("NOT_SUPPORTED", 3)));
    }

    @Test
    void targetOfAnotherOrganizationPointingAtThePortfolio_neverCounted() {
        UUID p = portfolio(orgId);
        hosts(target(orgId, "a." + suffix, p), "SUPPORTED", 1, "own");
        // PortfolioController only adds same-organization targets, but the schema does not
        // enforce it: the query must not trust portfolio_id alone.
        hosts(target(otherOrgId, "x." + suffix, p), "NOT_SUPPORTED", 4, "foreign");

        assertThat(counts(orgId, List.of(p)).get(p)).isEqualTo(Map.of("SUPPORTED", 1));
    }

    @Test
    void sameHostnameUnderTwoMembers_countedOnce_fromTheMostRecentRow() {
        UUID p = portfolio(orgId);
        // One member is a subdomain of the other, so both targets' scans store this host.
        UUID apex = target(orgId, suffix, p);
        UUID shop = target(orgId, "shop." + suffix, p);
        String shared = "shop." + suffix;
        repository.upsert(apex, shared, "NOT_SUPPORTED", null);
        repository.upsert(shop, shared, "SUPPORTED", "X25519MLKEM768");
        age(apex, shared, Duration.ofDays(2));
        repository.upsert(apex, "www." + suffix, "SUPPORTED", null);

        assertThat(counts(orgId, List.of(p)).get(p)).isEqualTo(Map.of("SUPPORTED", 2));

        // The other way round: the older row is now the SUPPORTED one.
        age(shop, shared, Duration.ofDays(3));
        assertThat(counts(orgId, List.of(p)).get(p)).isEqualTo(Map.of("SUPPORTED", 1, "NOT_SUPPORTED", 1));
    }
}
