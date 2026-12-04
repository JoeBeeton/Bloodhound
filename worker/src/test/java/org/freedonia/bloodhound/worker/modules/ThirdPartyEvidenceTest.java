package org.freedonia.bloodhound.worker.modules;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class ThirdPartyEvidenceTest {

    @Test
    void ordinaryEvidence_keptAsCaptured() {
        assertThat(ThirdPartyEvidence.text("nginx/1.18.0 (Ubuntu)", 100)).isEqualTo("nginx/1.18.0 (Ubuntu)");
        assertThat(ThirdPartyEvidence.text("<script>alert(1)</script>", 100)).isEqualTo("<script>alert(1)</script>");
        assertThat(ThirdPartyEvidence.text("line one\nline two", 100)).isEqualTo("line one\nline two");
    }

    @Test
    void nullBlankOrNothingLeft_isNull() {
        assertThat(ThirdPartyEvidence.text(null, 100)).isNull();
        assertThat(ThirdPartyEvidence.text("  ", 100)).isNull();
        assertThat(ThirdPartyEvidence.text("\u0000\u001b[0m", 100)).isNull();
    }

    @Test
    void cleanedMaskedThenCapped() {
        String raw = "\u001b[31mAuthorization: Bearer abc.def.ghi\u001b[0m " + "x".repeat(200);
        String shown = ThirdPartyEvidence.text(raw, 60);
        assertThat(shown).startsWith("Authorization: Bearer *********** xxx").endsWith("...[truncated]").hasSize(60);
    }

    /** A credential sitting right at the cap is masked before the cut, not cut first and then missed. */
    @Test
    void credentialCrossingTheCap_stillMasked() {
        String token = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789AB";
        String shown = ThirdPartyEvidence.text("y".repeat(40) + " " + token, 50);
        assertThat(shown).doesNotContain("abcdefghij");
    }

    @Test
    void cardNumbers_luhnValidMasked_othersKept() {
        // Standard published test card numbers, not real cards.
        assertThat(ThirdPartyEvidence.text("card 4111111111111111 on file", 100)).isEqualTo("card 4111…1111 on file");
        assertThat(ThirdPartyEvidence.text("card 5555-5555-5555-4444.", 100)).isEqualTo("card 5555…4444.");
        assertThat(ThirdPartyEvidence.text("amex 3782 822463 10005", 100)).isEqualTo("amex 3782…0005");
        // Fails Luhn: kept.
        assertThat(ThirdPartyEvidence.text("order 4111111111111112", 100)).isEqualTo("order 4111111111111112");
        // Inside a longer token (a hash), or a millisecond timestamp: kept.
        assertThat(ThirdPartyEvidence.text("etag a4111111111111111f", 100)).isEqualTo("etag a4111111111111111f");
        assertThat(ThirdPartyEvidence.text("ts=1733312345678", 100)).isEqualTo("ts=1733312345678");
    }

    @Test
    void luhn() {
        assertThat(ThirdPartyEvidence.luhnValid("4111111111111111")).isTrue();
        assertThat(ThirdPartyEvidence.luhnValid("378282246310005")).isTrue();
        assertThat(ThirdPartyEvidence.luhnValid("4111111111111112")).isFalse();
    }

    @Test
    void emailAddresses_notMasked() {
        assertThat(ThirdPartyEvidence.text("contact: someone@example.com", 100)).isEqualTo("contact: someone@example.com");
    }

    @Test
    void list_dedupesAfterCleaning_capsEntriesWithMarker() {
        assertThat(ThirdPartyEvidence.list(List.of("a", "a\u0000", " ", "b", "c", "d"), 2, 100))
                .containsExactly("a", "b", "[2 more not shown]");
        assertThat(ThirdPartyEvidence.list(List.of("a", "b"), 2, 100)).containsExactly("a", "b");
        assertThat(ThirdPartyEvidence.list(List.of(), 2, 100)).isEmpty();
    }

    @Test
    void personalData_lengthOnly_noHash() {
        assertThat(ThirdPartyEvidence.personalData("someone@example.com")).isEqualTo("[personal data masked, 19 chars]");
        assertThat(ThirdPartyEvidence.personalData(null)).isNull();
        assertThat(ThirdPartyEvidence.personalData(" ")).isNull();
    }
}
