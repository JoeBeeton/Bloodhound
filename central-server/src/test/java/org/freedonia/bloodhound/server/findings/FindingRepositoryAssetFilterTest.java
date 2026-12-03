package org.freedonia.bloodhound.server.findings;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** The affectedAsset filter also matches "asset (label)" rows; the hostname's own LIKE wildcards must not widen it. */
class FindingRepositoryAssetFilterTest {

    @Test
    void plainHostname_matchesItsLabelledForm() {
        assertThat(FindingRepository.labelledAssetPattern("app.example.com")).isEqualTo("app.example.com (%");
    }

    @Test
    void likeWildcardsInTheAsset_areEscaped() {
        assertThat(FindingRepository.labelledAssetPattern("_dmarc.example.com")).isEqualTo("\\_dmarc.example.com (%");
        assertThat(FindingRepository.labelledAssetPattern("a%b\\c")).isEqualTo("a\\%b\\\\c (%");
    }
}
