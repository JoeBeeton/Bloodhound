package org.freedonia.bloodhound.worker.modules.common;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

/** The portscan behaviour (cap 200) is covered by Zgrab2JsonParserTest; this covers the shared helper's own cap parameter. */
class ServerTextTest {

    @Test
    void controlCharactersAndNonAsciiBecomeSingleSpaces_markupKept() {
        assertThat(ServerText.sanitize("\r\n a\u0000\u001bb\u00e9 <i>c</i>\t", 50)).isEqualTo("a b <i>c</i>");
    }

    @Test
    void cutTextEndsInTheMarkerWithinTheGivenCap() {
        assertThat(ServerText.sanitize("x".repeat(100), 10)).isEqualTo("xxxxxxx...");
        assertThat(ServerText.sanitize("x".repeat(10), 10)).isEqualTo("x".repeat(10));
    }

    @Test
    void nullIsEmpty() {
        assertThat(ServerText.sanitize(null, 10)).isEmpty();
    }

    @Test
    void capMustLeaveRoomForTheMarker() {
        assertThatThrownBy(() -> ServerText.sanitize("abc", 3)).isInstanceOf(IllegalArgumentException.class);
    }

    // --- cleanEvidence / capEvidence ---

    @Test
    void evidence_keepsNewlinesTabsAndNonAscii_normalisesLineEnds() {
        assertThat(ServerText.cleanEvidence("caf\u00e9\t\u65e5\u672c\r\nb\rc\u2028d <i>e</i>", 100))
                .isEqualTo("caf\u00e9\t\u65e5\u672c\nb\nc\nd <i>e</i>");
    }

    @Test
    void evidence_dropsAnsiSequencesControlsNulAndBidi() {
        assertThat(ServerText.cleanEvidence("\u001b[1;31mred\u001b[0m \u001b]0;title\u0007x\u0000y\u007f\u0085z", 100))
                .isEqualTo("red xy\nz");
        assertThat(ServerText.cleanEvidence("a\u202eb\u2066c\u200fd\u009b2Je", 100)).isEqualTo("abcde");
        assertThat(ServerText.cleanEvidence("\u001b7a\u001b]8;;http://x\u001b\\b", 100)).isEqualTo("ab");
    }

    @Test
    void evidence_dropsUnpairedSurrogates_keepsPairs() {
        assertThat(ServerText.cleanEvidence("a\ud800b\udc00c\ud83d\ude00", 100)).isEqualTo("abc\ud83d\ude00");
    }

    @Test
    void evidence_readsOnlyUpToTheInputLimit() {
        assertThat(ServerText.cleanEvidence("x".repeat(1_000_000), 10)).isEqualTo("x".repeat(10));
        assertThat(ServerText.cleanEvidence(null, 10)).isEmpty();
    }

    @Test
    void evidenceCap_marksCutText_neverSplitsASurrogatePair() {
        assertThat(ServerText.capEvidence("x".repeat(30), 20)).isEqualTo("xxxxx ...[truncated]").hasSize(20);
        assertThat(ServerText.capEvidence("x".repeat(20), 20)).isEqualTo("x".repeat(20));
        assertThat(ServerText.capEvidence("xxxx\ud83d\ude00" + "y".repeat(30), 20)).isEqualTo("xxxx ...[truncated]");
        assertThat(ServerText.capEvidence(null, 20)).isNull();
        assertThatThrownBy(() -> ServerText.capEvidence("abc", 5)).isInstanceOf(IllegalArgumentException.class);
    }
}
