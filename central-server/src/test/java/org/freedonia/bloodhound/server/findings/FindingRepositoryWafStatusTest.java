package org.freedonia.bloodhound.server.findings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;

/** WAF vendor shown on the attack-surface map, from NUCLEI_waf-detect's matcher names. */
class FindingRepositoryWafStatusTest {

    private record Row(String scope, String ruleId, String vendor, String vendorsJson) {}

    private static Map<String, FindingRepository.WafStatus> statusFor(List<Row> rows) {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        doAnswer(invocation -> {
                    RowCallbackHandler handler = invocation.getArgument(1);
                    for (Row row : rows) {
                        handler.processRow(resultSet(row));
                    }
                    return null;
                })
                .when(jdbc)
                .query(anyString(), any(RowCallbackHandler.class), any(Object[].class));
        return new FindingRepository(jdbc, new ObjectMapper()).findWafStatusByTarget(UUID.randomUUID());
    }

    private static ResultSet resultSet(Row row) throws SQLException {
        ResultSet rs = mock(ResultSet.class);
        when(rs.getString("scan_scope")).thenReturn(row.scope());
        when(rs.getString("rule_id")).thenReturn(row.ruleId());
        when(rs.getString("vendor")).thenReturn(row.vendor());
        when(rs.getString("vendors")).thenReturn(row.vendorsJson());
        return rs;
    }

    @Test
    void twoVendorsInOneMergedFinding_areBothReported_sorted() {
        Map<String, FindingRepository.WafStatus> status = statusFor(List.of(
                new Row("www.example.com", "NUCLEI_waf-detect", "akamai", "[\"cloudflare\", \"akamai\"]")));

        assertThat(status.get("www.example.com")).isEqualTo(new FindingRepository.WafStatus("akamai, cloudflare", true));
    }

    @Test
    void vendorsAcrossSeveralRowsOfOneHost_areUnioned_notLastRowWins() {
        Map<String, FindingRepository.WafStatus> status = statusFor(List.of(
                // A row written before matchers were merged: matcherName only.
                new Row("www.example.com", "NUCLEI_waf-detect", "cloudflare", null),
                new Row("www.example.com", "NUCLEI_waf-detect", "akamai", "[\"akamai\"]"),
                new Row("www.example.com", "NUCLEI_tech-detect", "nginx", "[\"nginx\"]"),
                new Row("api.example.com", "NUCLEI_tech-detect", "nginx", "[\"nginx\"]")));

        assertThat(status.get("www.example.com").vendor()).isEqualTo("akamai, cloudflare");
        assertThat(status.get("api.example.com")).isEqualTo(new FindingRepository.WafStatus(null, true));
    }

    @Test
    void malformedMatcherNames_fallBackToTheSingleName() {
        FindingRepository repo = new FindingRepository(mock(JdbcTemplate.class), new ObjectMapper());

        assertThat(repo.wafVendors("not json", "cloudflare")).containsExactly("cloudflare");
        assertThat(repo.wafVendors(null, null)).isEmpty();
        assertThat(FindingRepository.joinVendors(Set.of())).isNull();
    }
}
