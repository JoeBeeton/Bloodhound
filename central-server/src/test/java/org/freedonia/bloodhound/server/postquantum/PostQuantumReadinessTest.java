package org.freedonia.bloodhound.server.postquantum;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Test;

class PostQuantumReadinessTest {

    @Test
    void percent_supportedOverAssessed_unknownExcluded() {
        var counts = PostQuantumReadiness.Counts.from(
                Map.of("SUPPORTED", 3, "NOT_SUPPORTED", 4, "NO_TLS13", 1, "UNKNOWN", 10));

        // 3 / (3 + 4 + 1) = 37.5% -> 38
        assertThat(counts.readinessPercent()).isEqualTo(38);
        assertThat(counts.total()).isEqualTo(18);
    }

    @Test
    void percent_roundsToTheNearestWholeNumber() {
        assertThat(PostQuantumReadiness.Counts.from(Map.of("SUPPORTED", 1, "NOT_SUPPORTED", 2)).readinessPercent())
                .isEqualTo(33);
        assertThat(PostQuantumReadiness.Counts.from(Map.of("SUPPORTED", 2, "NO_TLS13", 1)).readinessPercent())
                .isEqualTo(67);
        assertThat(PostQuantumReadiness.Counts.from(Map.of("SUPPORTED", 5)).readinessPercent()).isEqualTo(100);
        assertThat(PostQuantumReadiness.Counts.from(Map.of("NOT_SUPPORTED", 5)).readinessPercent()).isZero();
    }

    @Test
    void percent_nullWhenTheDenominatorIsZero() {
        assertThat(PostQuantumReadiness.Counts.from(Map.of()).readinessPercent()).isNull();
        assertThat(PostQuantumReadiness.Counts.from(Map.of("UNKNOWN", 6)).readinessPercent()).isNull();
    }

    @Test
    void unrecognisedStatusKeys_ignored() {
        var counts = PostQuantumReadiness.Counts.from(Map.of("SUPPORTED", 1, "BOGUS", 99));

        assertThat(counts.total()).isEqualTo(1);
        assertThat(counts.readinessPercent()).isEqualTo(100);
    }

    @Test
    void cutoff_isFourteenDaysBack() {
        assertThat(PostQuantumReadiness.cutoff(Instant.parse("2026-12-15T12:00:00Z")))
                .isEqualTo(Instant.parse("2026-12-01T12:00:00Z"));
    }
}
