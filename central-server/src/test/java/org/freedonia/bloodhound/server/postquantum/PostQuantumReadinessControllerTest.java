package org.freedonia.bloodhound.server.postquantum;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.freedonia.bloodhound.server.auth.JwtPrincipal;
import org.freedonia.bloodhound.server.postquantum.PostQuantumStatusRepository.HostStatus;
import org.freedonia.bloodhound.server.postquantum.dto.PostQuantumReadinessResponse;
import org.freedonia.bloodhound.server.target.Target;
import org.freedonia.bloodhound.server.target.TargetRepository;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class PostQuantumReadinessControllerTest {

    private static final Instant NOW = Instant.parse("2026-12-15T12:00:00Z");
    private static final Instant CUTOFF = Instant.parse("2026-12-01T12:00:00Z");

    private final TargetRepository targetRepository = mock(TargetRepository.class);
    private final PostQuantumStatusRepository statusRepository = mock(PostQuantumStatusRepository.class);
    private final PostQuantumReadinessController controller =
            new PostQuantumReadinessController(targetRepository, statusRepository, Clock.fixed(NOW, ZoneOffset.UTC));

    private final UUID orgId = UUID.randomUUID();
    private final UUID targetId = UUID.randomUUID();
    private final JwtPrincipal viewer = new JwtPrincipal(UUID.randomUUID(), orgId, "VIEWER", "viewer@example.com");

    private Target target() {
        return new Target(targetId, orgId, "example.com", "OWN", "UNAUTHORIZED", 3600, Instant.now(), true, Instant.now(), null);
    }

    @Test
    void ownTarget_countsPercentAndHostsOverTheFourteenDayWindow() {
        when(targetRepository.findByIdAndOrganization(targetId, orgId)).thenReturn(Optional.of(target()));
        when(statusRepository.countByStatus(targetId, CUTOFF))
                .thenReturn(Map.of("SUPPORTED", 1, "NOT_SUPPORTED", 1, "NO_TLS13", 1, "UNKNOWN", 1));
        Instant checked = NOW.minusSeconds(3600);
        when(statusRepository.findRecentByTarget(targetId, CUTOFF, PostQuantumReadinessController.MAX_HOSTS))
                .thenReturn(List.of(
                        new HostStatus("api.example.com", "NOT_SUPPORTED", null, checked),
                        new HostStatus("old.example.com", "NO_TLS13", null, checked),
                        new HostStatus("flaky.example.com", "UNKNOWN", null, checked),
                        new HostStatus("example.com", "SUPPORTED", "X25519MLKEM768", checked)));

        PostQuantumReadinessResponse response = controller.get(targetId, viewer);

        assertThat(response.supported()).isEqualTo(1);
        assertThat(response.notSupported()).isEqualTo(1);
        assertThat(response.noTls13()).isEqualTo(1);
        assertThat(response.unknown()).isEqualTo(1);
        assertThat(response.totalHosts()).isEqualTo(4);
        assertThat(response.readinessPercent()).as("1 / (1 + 1 + 1), UNKNOWN excluded").isEqualTo(33);
        assertThat(response.cutoff()).isEqualTo(CUTOFF);
        assertThat(response.windowDays()).isEqualTo(14);
        assertThat(response.hostsTruncated()).isFalse();
        assertThat(response.hosts())
                .extracting(PostQuantumReadinessResponse.Host::status)
                .containsExactly("NOT_SUPPORTED", "NO_TLS13", "UNKNOWN", "SUPPORTED");
        assertThat(response.hosts().get(3).group()).isEqualTo("X25519MLKEM768");
        assertThat(response.hosts().get(0).checkedAt()).isEqualTo(checked);
    }

    @Test
    void ownTarget_neverScanned_zeroCountsAndNullPercent() {
        when(targetRepository.findByIdAndOrganization(targetId, orgId)).thenReturn(Optional.of(target()));

        PostQuantumReadinessResponse response = controller.get(targetId, viewer);

        assertThat(response.totalHosts()).isZero();
        assertThat(response.readinessPercent()).isNull();
        assertThat(response.hosts()).isEmpty();
    }

    @Test
    void ownTarget_onlyUnknownHosts_nullPercent() {
        when(targetRepository.findByIdAndOrganization(targetId, orgId)).thenReturn(Optional.of(target()));
        when(statusRepository.countByStatus(targetId, CUTOFF)).thenReturn(Map.of("UNKNOWN", 3));

        PostQuantumReadinessResponse response = controller.get(targetId, viewer);

        assertThat(response.unknown()).isEqualTo(3);
        assertThat(response.readinessPercent()).isNull();
    }

    @Test
    void hostListCappedAtTheBound_countsStillCoverEveryHost() {
        when(targetRepository.findByIdAndOrganization(targetId, orgId)).thenReturn(Optional.of(target()));
        when(statusRepository.countByStatus(targetId, CUTOFF)).thenReturn(Map.of("NO_TLS13", 1500));
        List<HostStatus> capped = java.util.stream.IntStream.range(0, PostQuantumReadinessController.MAX_HOSTS)
                .mapToObj(i -> new HostStatus("h" + i + ".example.com", "NO_TLS13", null, NOW))
                .toList();
        when(statusRepository.findRecentByTarget(targetId, CUTOFF, 1000)).thenReturn(capped);

        PostQuantumReadinessResponse response = controller.get(targetId, viewer);

        assertThat(response.hosts()).hasSize(1000);
        assertThat(response.hostLimit()).isEqualTo(1000);
        assertThat(response.hostsTruncated()).isTrue();
        assertThat(response.noTls13()).isEqualTo(1500);
    }

    @Test
    void anotherOrganizationsTarget_and_unknownId_behaveIdentically_neverReadStatus() {
        UUID otherOrgsTarget = UUID.randomUUID();
        UUID unknown = UUID.randomUUID();
        // findByIdAndOrganization scopes by the caller's org, so another org's target is simply
        // not found - exactly like an id that does not exist at all.
        when(targetRepository.findByIdAndOrganization(otherOrgsTarget, orgId)).thenReturn(Optional.empty());
        when(targetRepository.findByIdAndOrganization(unknown, orgId)).thenReturn(Optional.empty());

        ResponseStatusException foreign = catchStatus(otherOrgsTarget);
        ResponseStatusException missing = catchStatus(unknown);

        assertThat(foreign.getStatusCode().value()).isEqualTo(404);
        assertThat(missing.getStatusCode()).isEqualTo(foreign.getStatusCode());
        assertThat(missing.getReason()).isEqualTo(foreign.getReason());
        verify(statusRepository, never()).countByStatus(any(), any());
        verify(statusRepository, never()).findRecentByTarget(any(), any(), anyInt());
    }

    @Test
    void everyUserRole_mayRead() {
        when(targetRepository.findByIdAndOrganization(targetId, orgId)).thenReturn(Optional.of(target()));
        for (String role : List.of("ADMIN", "ANALYST", "VIEWER", "API_KEY")) {
            JwtPrincipal principal = new JwtPrincipal(UUID.randomUUID(), orgId, role, "user@example.com");
            assertThat(controller.get(targetId, principal).totalHosts()).isZero();
        }
    }

    private ResponseStatusException catchStatus(UUID id) {
        Throwable thrown = org.assertj.core.api.Assertions.catchThrowable(() -> controller.get(id, viewer));
        assertThat(thrown).isInstanceOf(ResponseStatusException.class);
        return (ResponseStatusException) thrown;
    }
}
