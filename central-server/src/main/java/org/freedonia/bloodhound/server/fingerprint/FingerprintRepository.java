package org.freedonia.bloodhound.server.fingerprint;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

/**
 * Owns the fingerprints table: a current-state snapshot per (target, hostname) - unlike
 * whois_records this deliberately keeps no history, see the V11 migration comment for why.
 * A row is replaced whole when its host is evaluated ({@link #upsert}), left alone when the host
 * was not gradeable or did not answer ({@link #insertIfAbsent}, or no call at all), and deleted
 * when the host no longer exists ({@link #deleteHosts}) - see FingerprintIngestionService, and
 * findings.DeadHostFindingCloser for hosts that stopped resolving and so are never fingerprinted again.
 */
@Repository
public class FingerprintRepository {

    private final JdbcTemplate jdbc;
    private final ObjectMapper objectMapper;

    public FingerprintRepository(JdbcTemplate jdbc, ObjectMapper objectMapper) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
    }

    private final RowMapper<Fingerprint> rowMapper = (rs, rowNum) -> new Fingerprint(
            UUID.fromString(rs.getString("id")),
            UUID.fromString(rs.getString("target_id")),
            rs.getString("hostname"),
            parseTechnologies(rs.getString("technologies")),
            rs.getString("hosting_provider"),
            rs.getString("hosting_asn"),
            rs.getString("hosting_asn_org"),
            parseStringList(rs.getString("third_party_origins")),
            rs.getTimestamp("captured_at").toInstant());

    public List<Fingerprint> findByTarget(UUID targetId) {
        return jdbc.query(
                "SELECT * FROM fingerprints WHERE target_id = ? ORDER BY hostname", rowMapper, targetId);
    }

    public void upsert(
            UUID targetId,
            String hostname,
            List<Technology> technologies,
            String hostingProvider,
            String hostingAsn,
            String hostingAsnOrg,
            List<String> thirdPartyOrigins) {
        jdbc.update(
                """
                INSERT INTO fingerprints (id, target_id, hostname, technologies, hosting_provider, hosting_asn, hosting_asn_org, third_party_origins, captured_at)
                VALUES (?, ?, ?, ?::jsonb, ?, ?, ?, ?::jsonb, now())
                ON CONFLICT (target_id, hostname) DO UPDATE
                SET technologies = EXCLUDED.technologies, hosting_provider = EXCLUDED.hosting_provider,
                    hosting_asn = EXCLUDED.hosting_asn, hosting_asn_org = EXCLUDED.hosting_asn_org,
                    third_party_origins = EXCLUDED.third_party_origins, captured_at = now()
                """,
                UUID.randomUUID(),
                targetId,
                hostname,
                writeJson(technologies),
                hostingProvider,
                hostingAsn,
                hostingAsnOrg,
                writeJson(thirdPartyOrigins == null ? List.of() : thirdPartyOrigins));
    }

    /**
     * Records a host seen for the first time on a response that was not gradeable (a WAF
     * challenge, a 5xx): something is better than nothing for a host never fingerprinted before,
     * but an existing row - built from a real response - is not overwritten by the thin one.
     */
    public void insertIfAbsent(
            UUID targetId,
            String hostname,
            List<Technology> technologies,
            String hostingProvider,
            String hostingAsn,
            String hostingAsnOrg,
            List<String> thirdPartyOrigins) {
        jdbc.update(
                """
                INSERT INTO fingerprints (id, target_id, hostname, technologies, hosting_provider, hosting_asn, hosting_asn_org, third_party_origins, captured_at)
                VALUES (?, ?, ?, ?::jsonb, ?, ?, ?, ?::jsonb, now())
                ON CONFLICT (target_id, hostname) DO NOTHING
                """,
                UUID.randomUUID(),
                targetId,
                hostname,
                writeJson(technologies),
                hostingProvider,
                hostingAsn,
                hostingAsnOrg,
                writeJson(thirdPartyOrigins == null ? List.of() : thirdPartyOrigins));
    }

    /**
     * Drops the rows of hosts that no longer exist. Rows were previously never deleted at all
     * (only a target's own deletion cascaded), so a decommissioned host kept its last fingerprint
     * - and every TECH_* finding derived from it - for as long as the target existed.
     */
    public int deleteHosts(UUID targetId, java.util.Collection<String> hostnames) {
        if (hostnames.isEmpty()) {
            return 0;
        }
        // IN (...) placeholders rather than ANY(?) - see SubdomainRepository#markScanned for why.
        String placeholders = String.join(",", java.util.Collections.nCopies(hostnames.size(), "?"));
        Object[] args = new Object[hostnames.size() + 1];
        args[0] = targetId;
        int i = 1;
        for (String hostname : hostnames) {
            args[i++] = hostname;
        }
        return jdbc.update(
                "DELETE FROM fingerprints WHERE target_id = ? AND hostname IN (" + placeholders + ")", args);
    }

    private List<Technology> parseTechnologies(String json) {
        if (json == null || json.isBlank()) {
            return List.of();
        }
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (JsonProcessingException e) {
            return List.of();
        }
    }

    private List<String> parseStringList(String json) {
        if (json == null || json.isBlank()) {
            return List.of();
        }
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (JsonProcessingException e) {
            return List.of();
        }
    }

    private String writeJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value == null ? List.of() : value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("failed to serialize fingerprint data", e);
        }
    }
}
