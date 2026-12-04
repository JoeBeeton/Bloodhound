package org.freedonia.bloodhound.server.postquantum;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;

/**
 * How {@link PostQuantumStatusRepository#countByStatusForPortfolios} builds and binds its query.
 * The SQL itself (pooling, the hostname de-duplication, the organization filter) only shows
 * against a real database - see PostQuantumStatusRepositorySqlIntegrationTest.
 */
class PostQuantumStatusRepositoryTest {

    private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
    private final PostQuantumStatusRepository repository = new PostQuantumStatusRepository(jdbc);

    @Test
    void noPortfolios_noQuery() {
        assertThat(repository.countByStatusForPortfolios(UUID.randomUUID(), List.of(), Instant.now())).isEmpty();
        verifyNoInteractions(jdbc);
    }

    @Test
    void everyValueIsABoundParameter_organizationFirst_thenPortfolioIds_thenCutoff() throws Exception {
        UUID orgId = UUID.randomUUID();
        UUID p1 = UUID.randomUUID();
        UUID p2 = UUID.randomUUID();
        Instant since = Instant.parse("2026-11-20T00:00:00Z");
        AtomicReference<String> sql = new AtomicReference<>();
        AtomicReference<Object[]> args = new AtomicReference<>();
        ResultSet rs = mock(ResultSet.class);
        when(rs.getString("portfolio_id")).thenReturn(p1.toString());
        when(rs.getString("status")).thenReturn("SUPPORTED");
        when(rs.getInt("n")).thenReturn(10);
        doAnswer(invocation -> {
                    sql.set(invocation.getArgument(0));
                    args.set((Object[]) invocation.getRawArguments()[2]);
                    ((RowCallbackHandler) invocation.getArgument(1)).processRow(rs);
                    return null;
                })
                .when(jdbc)
                .query(anyString(), any(RowCallbackHandler.class), any(Object[].class));

        Map<UUID, Map<String, Integer>> result = repository.countByStatusForPortfolios(orgId, List.of(p1, p2), since);

        assertThat(result).isEqualTo(Map.of(p1, Map.of("SUPPORTED", 10)));
        assertThat(sql.get())
                .contains("t.organization_id = ?")
                .contains("t.portfolio_id IN (?,?)")
                .contains("s.checked_at >= ?")
                .doesNotContain(orgId.toString())
                .doesNotContain(p1.toString());
        assertThat(args.get()).containsExactly(orgId, p1, p2, Timestamp.from(since));
    }
}
