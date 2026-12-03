package org.freedonia.bloodhound.server.postquantum.dto;

import java.time.Instant;
import java.util.List;
import org.freedonia.bloodhound.server.postquantum.PostQuantumReadiness;
import org.freedonia.bloodhound.server.postquantum.PostQuantumStatusRepository;

/**
 * GET /api/v1/targets/{id}/post-quantum-readiness. Counts and the percentage cover every host
 * checked since {@code cutoff}; {@code hosts} is the same set, NOT_SUPPORTED first, capped at
 * {@code hostLimit} ({@code hostsTruncated} says whether the cap cut it short).
 *
 * @param readinessPercent SUPPORTED / (SUPPORTED + NOT_SUPPORTED + NO_TLS13), whole number; null
 *     when none of those has a host. UNKNOWN is excluded and only counted.
 */
public record PostQuantumReadinessResponse(
        int supported,
        int notSupported,
        int noTls13,
        int unknown,
        int totalHosts,
        Integer readinessPercent,
        Instant cutoff,
        int windowDays,
        int hostLimit,
        boolean hostsTruncated,
        List<Host> hosts) {

    public record Host(String hostname, String status, String group, Instant checkedAt) {

        public static Host from(PostQuantumStatusRepository.HostStatus row) {
            return new Host(row.hostname(), row.status(), row.groupName(), row.checkedAt());
        }
    }

    public static PostQuantumReadinessResponse of(
            PostQuantumReadiness.Counts counts,
            Instant cutoff,
            int hostLimit,
            List<PostQuantumStatusRepository.HostStatus> rows) {
        return new PostQuantumReadinessResponse(
                counts.supported(),
                counts.notSupported(),
                counts.noTls13(),
                counts.unknown(),
                counts.total(),
                counts.readinessPercent(),
                cutoff,
                (int) PostQuantumReadiness.WINDOW.toDays(),
                hostLimit,
                counts.total() > rows.size(),
                rows.stream().map(Host::from).toList());
    }
}
