package org.freedonia.bloodhound.server.findings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.freedonia.bloodhound.server.fingerprint.FingerprintRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCreator;
import org.springframework.jdbc.core.RowMapper;

/**
 * The statement shape of {@link DeadHostFindingCloser}: at most one SELECT, one findings UPDATE and
 * one fingerprints DELETE per call however many findings or fingerprints a target has, nothing at
 * all when there is nothing to do, and the parameters it binds. The real FingerprintRepository runs
 * over the same mocked JdbcTemplate, so its DELETE is counted too. The SQL itself runs against a
 * real Postgres in DeadHostFindingCloserSqlIntegrationTest.
 */
class DeadHostFindingCloserTest {

    private static final Instant NOW = Instant.parse("2026-12-04T12:00:00Z");

    private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
    private final DeadHostFindingCloser closer = new DeadHostFindingCloser(
            jdbc, new FingerprintRepository(jdbc, new ObjectMapper()), Duration.ofDays(7), Clock.fixed(NOW, ZoneOffset.UTC));
    private final UUID targetId = UUID.randomUUID();

    private static DeadHostFindingCloser.Candidate row(UUID id, String module, String rule, String asset, String host) {
        return new DeadHostFindingCloser.Candidate(host, host, id, module, rule, asset);
    }

    /** A dead host with no candidate finding: the LEFT JOIN's all-null side. */
    private static DeadHostFindingCloser.Candidate hostOnly(String host) {
        return new DeadHostFindingCloser.Candidate(host, host, null, null, null, null);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private void selectReturns(List<DeadHostFindingCloser.Candidate> rows) {
        when(jdbc.query(any(PreparedStatementCreator.class), any(RowMapper.class))).thenReturn((List) rows);
    }

    private void verifyFingerprintDelete(int times, int hostCount) {
        verify(jdbc, times(times)).update(
                eq("DELETE FROM fingerprints WHERE target_id = ? AND hostname IN ("
                        + String.join(",", java.util.Collections.nCopies(hostCount, "?")) + ")"),
                any(Object[].class));
    }

    @Test
    void noNonResolvingHosts_runsNoSqlAtAll() {
        assertThat(closer.closeFindingsOnDeadHosts(targetId, Set.of())).isEqualTo(new DeadHostFindingCloser.Outcome(0, 0));
        assertThat(closer.closeFindingsOnDeadHosts(targetId, List.of(" ", ""))).isEqualTo(new DeadHostFindingCloser.Outcome(0, 0));
        verifyNoInteractions(jdbc);
    }

    @Test
    void noHostQualifiesAsDead_onlyTheSelectRuns() {
        selectReturns(List.of());

        assertThat(closer.closeFindingsOnDeadHosts(targetId, Set.of("blip.example.com")))
                .isEqualTo(new DeadHostFindingCloser.Outcome(0, 0));

        verify(jdbc, times(1)).query(any(PreparedStatementCreator.class), any(RowMapper.class));
        verifyNoMoreInteractions(jdbc);
    }

    @Test
    void thousandsOfFindingsAcrossFiftyHosts_stillOneSelectOneUpdateOneDelete() throws Exception {
        List<DeadHostFindingCloser.Candidate> rows = new ArrayList<>();
        List<UUID> expected = new ArrayList<>();
        for (int i = 0; i < 5_000; i++) {
            UUID id = UUID.randomUUID();
            String host = "h" + (i % 50) + ".example.com";
            if (i % 2 == 0) {
                rows.add(row(id, "NUCLEI_SCAN", "NUCLEI_t" + i, "https://" + host + "/p" + i, host));
            } else {
                rows.add(row(id, "CVE_CORRELATION", "TECH_KNOWN_CVE", host + " (tech" + i + " 1.2." + i + ")", host));
            }
            expected.add(id);
        }
        // Pre-filter false positives the exact match must drop.
        rows.add(row(UUID.randomUUID(), "NUCLEI_SCAN", "NUCLEI_x", "https://not-h1.example.com/", "h1.example.com"));
        rows.add(row(UUID.randomUUID(), "NUCLEI_SCAN", "NUCLEI_x-takeover", "https://h1.example.com/", "h1.example.com"));
        selectReturns(rows);
        when(jdbc.update(any(PreparedStatementCreator.class))).thenReturn(expected.size());
        when(jdbc.update(anyString(), any(Object[].class))).thenReturn(50);

        DeadHostFindingCloser.Outcome outcome =
                closer.closeFindingsOnDeadHosts(targetId, List.of("h1.example.com", "H2.example.com."));

        assertThat(outcome).isEqualTo(new DeadHostFindingCloser.Outcome(5_000, 50));
        ArgumentCaptor<PreparedStatementCreator> select = ArgumentCaptor.forClass(PreparedStatementCreator.class);
        ArgumentCaptor<PreparedStatementCreator> update = ArgumentCaptor.forClass(PreparedStatementCreator.class);
        verify(jdbc, times(1)).query(select.capture(), any(RowMapper.class));
        verify(jdbc, times(1)).update(update.capture());
        verifyFingerprintDelete(1, 50);
        verifyNoMoreInteractions(jdbc);

        // The SELECT binds the target, the normalised host list and the grace cutoff.
        Connection con = mock(Connection.class);
        PreparedStatement ps = mock(PreparedStatement.class);
        Array array = mock(Array.class);
        when(con.prepareStatement(anyString())).thenReturn(ps);
        when(con.createArrayOf(anyString(), any())).thenReturn(array);
        select.getValue().createPreparedStatement(con);
        verify(con).prepareStatement(DeadHostFindingCloser.CANDIDATES_SQL);
        verify(con).createArrayOf("text", new Object[] {"h1.example.com", "h2.example.com"});
        Timestamp cutoff = Timestamp.from(NOW.minus(Duration.ofDays(7)));
        verify(ps).setTimestamp(3, cutoff);
        verify(ps).setTimestamp(4, cutoff);
        verify(ps).setObject(1, targetId);
        verify(ps).setObject(5, targetId);

        // The UPDATE carries exactly the confirmed ids, in one array, with the reason.
        Connection con2 = mock(Connection.class);
        PreparedStatement ps2 = mock(PreparedStatement.class);
        when(con2.prepareStatement(anyString())).thenReturn(ps2);
        ArgumentCaptor<Object[]> ids = ArgumentCaptor.forClass(Object[].class);
        when(con2.createArrayOf(eq("uuid"), ids.capture())).thenReturn(array);
        update.getValue().createPreparedStatement(con2);
        verify(con2).prepareStatement(DeadHostFindingCloser.CLOSE_SQL);
        verify(ps2).setString(1, DeadHostFindings.STATUS_REASON);
        assertThat(ids.getValue()).containsExactlyInAnyOrderElementsOf(expected);
    }

    @Test
    void deadHostWithNoClosableFinding_stillLosesItsFingerprints_withoutAnUpdate() {
        selectReturns(List.of(
                hostOnly("quiet.example.com"),
                row(UUID.randomUUID(), "NUCLEI_SCAN", "NUCLEI_x", "old.example.com.evil.test", "old.example.com")));
        when(jdbc.update(anyString(), any(Object[].class))).thenReturn(2);

        assertThat(closer.closeFindingsOnDeadHosts(targetId, Set.of("quiet.example.com", "old.example.com")))
                .isEqualTo(new DeadHostFindingCloser.Outcome(0, 2));

        verify(jdbc, times(1)).query(any(PreparedStatementCreator.class), any(RowMapper.class));
        ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
        verify(jdbc).update(anyString(), args.capture());
        assertThat(args.getValue()).containsExactly(targetId, "quiet.example.com", "old.example.com");
        verifyNoMoreInteractions(jdbc);
    }

    @Test
    void fingerprintsAreDeletedByTheHostnameAsStored() {
        selectReturns(List.of(new DeadHostFindingCloser.Candidate("Old.Example.com", "old.example.com", null, null, null, null)));

        closer.closeFindingsOnDeadHosts(targetId, Set.of("old.example.com"));

        ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
        verify(jdbc).update(anyString(), args.capture());
        assertThat(args.getValue()).containsExactly(targetId, "Old.Example.com");
    }

    @Test
    void oneFindingMatchedThroughTwoHosts_isClosedOnce() throws Exception {
        UUID id = UUID.randomUUID();
        // "a.example.com" is a substring of "data.example.com": the pre-filter joins the row to
        // both hosts, the exact match keeps only one, and the id goes into the UPDATE once.
        selectReturns(List.of(
                row(id, "PORT_SCAN_DEEP", "R", "data.example.com:22", "data.example.com"),
                row(id, "PORT_SCAN_DEEP", "R", "data.example.com:22", "a.example.com")));
        when(jdbc.update(any(PreparedStatementCreator.class))).thenReturn(1);

        assertThat(closer.closeFindingsOnDeadHosts(targetId, Set.of("data.example.com", "a.example.com")).findingsClosed())
                .isEqualTo(1);

        ArgumentCaptor<PreparedStatementCreator> update = ArgumentCaptor.forClass(PreparedStatementCreator.class);
        verify(jdbc).update(update.capture());
        Connection con = mock(Connection.class);
        when(con.prepareStatement(anyString())).thenReturn(mock(PreparedStatement.class));
        ArgumentCaptor<Object[]> ids = ArgumentCaptor.forClass(Object[].class);
        when(con.createArrayOf(eq("uuid"), ids.capture())).thenReturn(mock(Array.class));
        update.getValue().createPreparedStatement(con);
        assertThat(ids.getValue()).containsExactly(id);
    }
}
