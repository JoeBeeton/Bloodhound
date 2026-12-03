package org.freedonia.bloodhound.server.postquantum;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.freedonia.bloodhound.common.scanmodule.PostQuantumByHost;
import org.freedonia.bloodhound.server.target.HostnamePattern;
import org.springframework.stereotype.Service;

/**
 * The TLS_ANALYSIS-specific branch in result ingestion, mirroring FingerprintIngestionService: the
 * worker reports each assessed host's post-quantum key-exchange status under
 * {@link PostQuantumByHost#METADATA_KEY}, and this persists it into tls_post_quantum_status.
 *
 * <p>The metadata comes from a worker and is treated as untrusted: every worker shares one API key,
 * so anything in it must be checked before it reaches the table or the UI. An entry is stored only
 * if all of these hold, and is otherwise skipped without failing the job (the findings in the same
 * result are still good):
 * <ul>
 *   <li>the key is a string that, lowercased and without a trailing dot, is at most 253 characters,
 *       matches {@link HostnamePattern} (the check target and subdomain creation use), and is the
 *       target's own hostname or a subdomain of it - so a worker cannot attach rows to another
 *       target's hosts or store arbitrary text;
 *   <li>the value is a map whose status is a string naming one of {@link PostQuantumByHost.Status};
 *   <li>its group is absent, or - only with SUPPORTED - a string naming one of
 *       {@link PostQuantumByHost#KNOWN_GROUPS}.
 * </ul>
 * At most {@link #MAX_ENTRIES} entries are looked at per job.
 */
@Service
public class PostQuantumIngestionService {

    /**
     * The worker reports the root plus at most 40 subdomains (TlsAnalysisModule's SUBDOMAIN_CAP);
     * this leaves headroom for that cap growing while bounding the work and rows one result can
     * cause.
     */
    static final int MAX_ENTRIES = 200;

    static final int MAX_HOSTNAME_LENGTH = 253;

    private static final Set<String> STATUSES =
            Stream.of(PostQuantumByHost.Status.values()).map(Enum::name).collect(Collectors.toUnmodifiableSet());
    private static final Set<String> GROUPS = Set.copyOf(PostQuantumByHost.KNOWN_GROUPS);

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(PostQuantumIngestionService.class);

    private final PostQuantumStatusRepository repository;

    public PostQuantumIngestionService(PostQuantumStatusRepository repository) {
        this.repository = repository;
    }

    record Accepted(String status, String groupName) {}

    /** @param targetHostname the target's own hostname; null (target gone) stores nothing. */
    public void ingest(UUID targetId, String targetHostname, Map<String, Object> rawMetadata) {
        if (targetHostname == null
                || rawMetadata == null
                || !(rawMetadata.get(PostQuantumByHost.METADATA_KEY) instanceof Map<?, ?> byHost)) {
            return;
        }
        String root = normalise(targetHostname);
        Map<String, Accepted> accepted = new LinkedHashMap<>();
        int seen = 0;
        int rejected = 0;
        for (Map.Entry<?, ?> entry : byHost.entrySet()) {
            if (++seen > MAX_ENTRIES) {
                rejected += byHost.size() - MAX_ENTRIES;
                break;
            }
            String hostname = validHostname(entry.getKey(), root);
            Accepted status = hostname == null ? null : validStatus(entry.getValue());
            if (status == null) {
                rejected++;
                continue;
            }
            accepted.put(hostname, status);
        }
        accepted.forEach((hostname, status) -> repository.upsert(targetId, hostname, status.status(), status.groupName()));
        if (rejected > 0) {
            log.warn("TLS_ANALYSIS for target {}: ignored {} invalid post-quantum status entr{}",
                    targetId, rejected, rejected == 1 ? "y" : "ies");
        }
    }

    /** The normalised hostname, or null when it is malformed or not the target's own. */
    static String validHostname(Object key, String root) {
        if (!(key instanceof String raw)) {
            return null;
        }
        String hostname = normalise(raw);
        if (hostname.isEmpty()
                || hostname.length() > MAX_HOSTNAME_LENGTH
                || !HostnamePattern.PATTERN.matcher(hostname).matches()) {
            return null;
        }
        // Same scope rule as SubdomainController#inScope: the root or a subdomain of it.
        return hostname.equals(root) || hostname.endsWith("." + root) ? hostname : null;
    }

    static Accepted validStatus(Object value) {
        if (!(value instanceof Map<?, ?> entry)
                || !(entry.get(PostQuantumByHost.STATUS_KEY) instanceof String status)
                || !STATUSES.contains(status)) {
            return null;
        }
        Object group = entry.get(PostQuantumByHost.GROUP_KEY);
        if (group == null) {
            return new Accepted(status, null);
        }
        if (!(group instanceof String groupName)
                || !GROUPS.contains(groupName)
                || !PostQuantumByHost.Status.SUPPORTED.name().equals(status)) {
            return null;
        }
        return new Accepted(status, groupName);
    }

    private static String normalise(String host) {
        // No trim: a key with whitespace is not a hostname, and HostnamePattern rejects it.
        String h = host.toLowerCase(Locale.ROOT);
        return h.endsWith(".") ? h.substring(0, h.length() - 1) : h;
    }
}
