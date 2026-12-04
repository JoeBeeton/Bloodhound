package org.freedonia.bloodhound.server.compare;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;
import org.freedonia.bloodhound.server.auth.JwtPrincipal;
import org.freedonia.bloodhound.server.compare.dto.TrendPoint;
import org.freedonia.bloodhound.server.portfolio.Portfolio;
import org.freedonia.bloodhound.server.portfolio.PortfolioRepository;
import org.freedonia.bloodhound.server.portfolio.PortfolioService;
import org.freedonia.bloodhound.server.postquantum.PostQuantumStatusRepository;
import org.freedonia.bloodhound.server.scoring.ScoreSnapshot;
import org.freedonia.bloodhound.server.scoring.ScoreSnapshotRepository;
import org.freedonia.bloodhound.server.target.Target;
import org.freedonia.bloodhound.server.target.TargetRepository;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class CompareControllerTest {

    private final TargetRepository targetRepository = mock(TargetRepository.class);
    private final ScoreSnapshotRepository scoreSnapshotRepository = mock(ScoreSnapshotRepository.class);
    private final PortfolioRepository portfolioRepository = mock(PortfolioRepository.class);
    private final PortfolioService portfolioService = mock(PortfolioService.class);
    private final PostQuantumStatusRepository postQuantumStatusRepository = mock(PostQuantumStatusRepository.class);
    private final CompareController controller = new CompareController(
            targetRepository, scoreSnapshotRepository, portfolioRepository, portfolioService, postQuantumStatusRepository);

    private final UUID orgId = UUID.randomUUID();
    private final JwtPrincipal principal = new JwtPrincipal(UUID.randomUUID(), orgId, "VIEWER", "u@example.com");

    private Target target(UUID id) {
        return new Target(id, orgId, "host-" + id, "OWN", "AUTHORIZED", 86400, Instant.now(), true, Instant.now(), null);
    }

    private Portfolio portfolio(UUID id) {
        return new Portfolio(id, orgId, "portfolio-" + id, Instant.now());
    }

    @Test
    void tooManyTargetIds_rejected_neverQueriesAnyRepository() {
        // An input-validation review found this had no bound at all - a crafted request with a
        // very long targetIds list would drive a proportionally long chain of sequential
        // findByIdAndOrganization + score-history lookups, one pair per id.
        List<UUID> tooMany = Stream.generate(UUID::randomUUID).limit(21).toList();

        assertThatThrownBy(() -> controller.compare(tooMany, null, "all", principal))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(e -> assertThat(((ResponseStatusException) e).getStatusCode().value()).isEqualTo(400));
        verify(targetRepository, never()).findByIdAndOrganization(any(), any());
        verify(scoreSnapshotRepository, never()).findDailyHistory(any(), any(), any());
    }

    @Test
    void tooManyCombinedTargetAndPortfolioIds_rejected() {
        List<UUID> targets = Stream.generate(UUID::randomUUID).limit(15).toList();
        List<UUID> portfolios = Stream.generate(UUID::randomUUID).limit(6).toList();

        assertThatThrownBy(() -> controller.compare(targets, portfolios, "all", principal))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(e -> assertThat(((ResponseStatusException) e).getStatusCode().value()).isEqualTo(400));
    }

    @Test
    void withinBound_stillReturnsASeriesPerTarget() {
        UUID id1 = UUID.randomUUID();
        UUID id2 = UUID.randomUUID();
        when(targetRepository.findByIdAndOrganization(id1, orgId)).thenReturn(Optional.of(target(id1)));
        when(targetRepository.findByIdAndOrganization(id2, orgId)).thenReturn(Optional.of(target(id2)));
        when(scoreSnapshotRepository.findDailyHistory(any(), any(), any())).thenReturn(Map.of());
        when(scoreSnapshotRepository.findLatestForTargets(any())).thenReturn(Map.of());

        var result = controller.compare(List.of(id1, id2), null, "all", principal);

        assertThat(result).hasSize(2);
        assertThat(result).allSatisfy(s -> {
            assertThat(s.points()).isEmpty();
            assertThat(s.latest()).isNull();
        });
    }

    @Test
    void portfolioIdsAlone_noTargetIds_returnsOneSeriesPerPortfolio() {
        UUID portfolioId = UUID.randomUUID();
        when(portfolioRepository.findByIdAndOrganization(portfolioId, orgId)).thenReturn(Optional.of(portfolio(portfolioId)));
        when(portfolioService.computeBlendedHistory(any(), any(), any())).thenReturn(List.of());

        var result = controller.compare(null, List.of(portfolioId), "all", principal);

        assertThat(result).hasSize(1);
        assertThat(result.get(0).targetType()).isEqualTo("PORTFOLIO");
    }

    private ScoreSnapshot snapshot(UUID targetId, Instant at, String score, String tier1) {
        return new ScoreSnapshot(UUID.randomUUID(), targetId, UUID.randomUUID(), at, new BigDecimal(score), "B",
                Map.of("TLS", new BigDecimal("70")), Map.of("HIGH", 2L), new BigDecimal(tier1), "B", null);
    }

    @Test
    void pointsCarryOnlyTheTrendFields_latestCarriesTheFullBreakdown() {
        UUID id = UUID.randomUUID();
        Instant day1 = Instant.parse("2026-11-01T18:00:00Z");
        Instant day2 = Instant.parse("2026-11-02T09:00:00Z");
        when(targetRepository.findByIdAndOrganization(id, orgId)).thenReturn(Optional.of(target(id)));
        when(scoreSnapshotRepository.findDailyHistory(eq(List.of(id)), any(), any()))
                .thenReturn(Map.of(id, List.of(snapshot(id, day1, "60", "65"), snapshot(id, day2, "70", "75"))));
        when(scoreSnapshotRepository.findLatestForTargets(List.of(id)))
                .thenReturn(Map.of(id, snapshot(id, day2, "70", "75")));

        var series = controller.compare(List.of(id), null, "90d", principal).get(0);

        assertThat(series.points()).extracting(TrendPoint::computedAt).containsExactly(day1, day2);
        assertThat(series.points().get(1).tier1OverallScore()).isEqualByComparingTo("75");
        assertThat(series.latest().categoryScores()).containsKey("TLS");
        assertThat(series.latest().findingCounts()).containsEntry("HIGH", 2L);
    }

    @Test
    void rangeAll_hasNoLowerBound_rangeDays_boundsFromThatManyDaysBack() {
        UUID id = UUID.randomUUID();
        when(targetRepository.findByIdAndOrganization(id, orgId)).thenReturn(Optional.of(target(id)));
        when(scoreSnapshotRepository.findDailyHistory(any(), any(), any())).thenReturn(Map.of());
        when(scoreSnapshotRepository.findLatestForTargets(any())).thenReturn(Map.of());

        controller.compare(List.of(id), null, "all", principal);
        verify(scoreSnapshotRepository).findDailyHistory(eq(List.of(id)), isNull(), any());

        Instant before = Instant.now();
        controller.compare(List.of(id), null, "1y", principal);
        verify(scoreSnapshotRepository).findDailyHistory(
                eq(List.of(id)),
                argThat(from -> from != null
                        && !from.isAfter(before.minus(365, ChronoUnit.DAYS).plusSeconds(5))
                        && !from.isBefore(before.minus(365, ChronoUnit.DAYS).minusSeconds(5))),
                any());
    }

    @Test
    void unknownRange_rejected() {
        assertThatThrownBy(() -> controller.compare(List.of(UUID.randomUUID()), null, "5y", principal))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(e -> assertThat(((ResponseStatusException) e).getStatusCode().value()).isEqualTo(400));
    }

    @Test
    void portfolioInAnotherOrg_notFound() {
        UUID portfolioId = UUID.randomUUID();
        when(portfolioRepository.findByIdAndOrganization(portfolioId, orgId)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> controller.compare(null, List.of(portfolioId), "all", principal))
                .isInstanceOf(ResponseStatusException.class);
    }

    @Test
    void postQuantumReadiness_perTarget_fromOneGroupedQueryOverTheWindow() {
        UUID ready = UUID.randomUUID();
        UUID notScanned = UUID.randomUUID();
        UUID portfolioId = UUID.randomUUID();
        when(targetRepository.findByIdAndOrganization(ready, orgId)).thenReturn(Optional.of(target(ready)));
        when(targetRepository.findByIdAndOrganization(notScanned, orgId)).thenReturn(Optional.of(target(notScanned)));
        when(portfolioRepository.findByIdAndOrganization(portfolioId, orgId)).thenReturn(Optional.of(portfolio(portfolioId)));
        when(portfolioService.computeBlendedHistory(any(), any(), any())).thenReturn(List.of());
        when(postQuantumStatusRepository.countByStatusForTargets(eq(List.of(ready, notScanned)), any()))
                .thenReturn(Map.of(ready, Map.of("SUPPORTED", 2, "NOT_SUPPORTED", 1, "UNKNOWN", 4)));

        Instant before = Instant.now();
        var result = controller.compare(List.of(ready, notScanned), List.of(portfolioId), "30d", principal);

        // 2 / (2 + 1) = 67%; the 4 UNKNOWN hosts are counted as checked but not in the percentage.
        assertThat(result.get(0).postQuantumReadinessPercent()).isEqualTo(67);
        assertThat(result.get(0).postQuantumCheckedHosts()).isEqualTo(7);
        assertThat(result.get(1).postQuantumReadinessPercent()).isNull();
        assertThat(result.get(1).postQuantumCheckedHosts()).isZero();
        // The portfolio has no recent rows: the same "not scanned" state as a target.
        assertThat(result.get(2).postQuantumReadinessPercent()).isNull();
        assertThat(result.get(2).postQuantumCheckedHosts()).isZero();
        verify(postQuantumStatusRepository).countByStatusForTargets(
                eq(List.of(ready, notScanned)),
                argThat(cutoff -> !cutoff.isAfter(before.minus(14, ChronoUnit.DAYS).plusSeconds(5))
                        && !cutoff.isBefore(before.minus(14, ChronoUnit.DAYS).minusSeconds(5))));
    }

    @Test
    void postQuantumReadiness_perPortfolio_pooledHostCounts_oneQueryForAllPortfolios() {
        UUID pooled = UUID.randomUUID();
        UUID notScanned = UUID.randomUUID();
        when(portfolioRepository.findByIdAndOrganization(pooled, orgId)).thenReturn(Optional.of(portfolio(pooled)));
        when(portfolioRepository.findByIdAndOrganization(notScanned, orgId))
                .thenReturn(Optional.of(portfolio(notScanned)));
        when(portfolioService.computeBlendedHistory(any(), any(), any())).thenReturn(List.of());
        // Members at 1 of 3 and 9 of 10 ready, pooled by the query into one set of host counts,
        // plus 2 UNKNOWN hosts.
        when(postQuantumStatusRepository.countByStatusForPortfolios(eq(orgId), eq(List.of(pooled, notScanned)), any()))
                .thenReturn(Map.of(pooled, Map.of("SUPPORTED", 10, "NOT_SUPPORTED", 2, "NO_TLS13", 1, "UNKNOWN", 2)));

        Instant before = Instant.now();
        var result = controller.compare(null, List.of(pooled, notScanned), "all", principal);

        // 10 / 13 = 77%, host-weighted - not the 62% average of 33% and 90%. UNKNOWN is counted
        // as checked but not in the percentage, as for a target.
        assertThat(result.get(0).postQuantumReadinessPercent()).isEqualTo(77);
        assertThat(result.get(0).postQuantumCheckedHosts()).isEqualTo(15);
        assertThat(result.get(1).postQuantumReadinessPercent()).isNull();
        assertThat(result.get(1).postQuantumCheckedHosts()).isZero();
        verify(postQuantumStatusRepository).countByStatusForPortfolios(
                eq(orgId),
                eq(List.of(pooled, notScanned)),
                argThat(cutoff -> !cutoff.isAfter(before.minus(14, ChronoUnit.DAYS).plusSeconds(5))
                        && !cutoff.isBefore(before.minus(14, ChronoUnit.DAYS).minusSeconds(5))));
        verify(postQuantumStatusRepository, org.mockito.Mockito.times(1)).countByStatusForPortfolios(any(), any(), any());
        // Members are read by the query itself, never looked up one by one for this.
        verify(targetRepository, never()).findByPortfolio(any());
    }

    @Test
    void portfolioInAnotherOrg_notFound_neverQueriesPostQuantumStatus() {
        UUID own = UUID.randomUUID();
        UUID foreign = UUID.randomUUID();
        when(portfolioRepository.findByIdAndOrganization(own, orgId)).thenReturn(Optional.of(portfolio(own)));
        when(portfolioRepository.findByIdAndOrganization(foreign, orgId)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> controller.compare(null, List.of(own, foreign), "all", principal))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(e -> assertThat(((ResponseStatusException) e).getStatusCode().value()).isEqualTo(404));
        verify(postQuantumStatusRepository, never()).countByStatusForPortfolios(any(), any(), any());
    }

    @Test
    void targetInAnotherOrg_notFound_neverQueriesPostQuantumStatus() {
        UUID foreign = UUID.randomUUID();
        when(targetRepository.findByIdAndOrganization(foreign, orgId)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> controller.compare(List.of(foreign), null, "all", principal))
                .isInstanceOf(ResponseStatusException.class);
        verify(postQuantumStatusRepository, never()).countByStatusForTargets(any(), any());
    }
}
