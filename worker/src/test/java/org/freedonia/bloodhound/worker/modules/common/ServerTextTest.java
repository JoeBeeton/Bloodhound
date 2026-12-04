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
}
