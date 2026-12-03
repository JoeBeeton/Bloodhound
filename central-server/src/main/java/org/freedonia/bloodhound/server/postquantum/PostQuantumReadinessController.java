package org.freedonia.bloodhound.server.postquantum;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.freedonia.bloodhound.server.auth.JwtPrincipal;
import org.freedonia.bloodhound.server.postquantum.dto.PostQuantumReadinessResponse;
import org.freedonia.bloodhound.server.target.Target;
import org.freedonia.bloodhound.server.target.TargetRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * A target's post-quantum readiness: what share of its recently checked TLS hosts negotiate a
 * hybrid post-quantum key exchange - see PostQuantumIngestionService for where the rows come from.
 *
 * <p>Access is the same as every other target-scoped read: any user role (and read-only API keys,
 * via SecurityConfig's GET allowlist for /api/v1/targets/**), and only for a target in the caller's
 * own organization - see {@link #requireOwnedTarget}.
 */
@RestController
public class PostQuantumReadinessController {

    /** Bounds the response: the counts still cover every host, only the list is cut. */
    static final int MAX_HOSTS = 1000;

    private final TargetRepository targetRepository;
    private final PostQuantumStatusRepository statusRepository;
    private final Clock clock;

    @Autowired
    public PostQuantumReadinessController(TargetRepository targetRepository, PostQuantumStatusRepository statusRepository) {
        this(targetRepository, statusRepository, Clock.systemUTC());
    }

    PostQuantumReadinessController(
            TargetRepository targetRepository, PostQuantumStatusRepository statusRepository, Clock clock) {
        this.targetRepository = targetRepository;
        this.statusRepository = statusRepository;
        this.clock = clock;
    }

    @GetMapping("/api/v1/targets/{id}/post-quantum-readiness")
    public PostQuantumReadinessResponse get(@PathVariable UUID id, @AuthenticationPrincipal JwtPrincipal principal) {
        requireOwnedTarget(id, principal);
        Instant cutoff = PostQuantumReadiness.cutoff(clock.instant());
        PostQuantumReadiness.Counts counts = PostQuantumReadiness.Counts.from(statusRepository.countByStatus(id, cutoff));
        return PostQuantumReadinessResponse.of(
                counts, cutoff, MAX_HOSTS, statusRepository.findRecentByTarget(id, cutoff, MAX_HOSTS));
    }

    /**
     * The same check as TargetController#requireOwnedTarget (and SubdomainController,
     * TargetAuthorizationController, FindingController): the target must belong to the caller's
     * organization, and another organization's target is the same 404 as one that does not exist.
     */
    private Target requireOwnedTarget(UUID id, JwtPrincipal principal) {
        return targetRepository
                .findByIdAndOrganization(id, principal.organizationId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }
}
