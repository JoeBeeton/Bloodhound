package org.freedonia.bloodhound.worker.modules.zap;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Pure tests of the spider-scope regex only - ZapScanRunner's network-facing workflow stays
 * untested here, per its own class doc. ZAP evaluates context regexes with java.util.regex, so
 * matching them with {@link Pattern} here is the same engine.
 */
class ZapScanRunnerTest {

    private static boolean inScope(String hostname, String url) {
        return Pattern.compile(ZapScanRunner.contextRegex(hostname)).matcher(url).matches();
    }

    @Test
    void contextRegex_includesTheHostOnDefaultPortsOverEitherScheme() {
        assertThat(inScope("example.com", "https://example.com/")).isTrue();
        assertThat(inScope("example.com", "http://example.com/")).isTrue();
        assertThat(inScope("example.com", "https://example.com")).isTrue();
        assertThat(inScope("example.com", "https://example.com/login?next=/admin")).isTrue();
        // Explicit default ports, in case ZAP spells them out when normalising.
        assertThat(inScope("example.com", "https://example.com:443/path")).isTrue();
        assertThat(inScope("example.com", "http://example.com:80/path")).isTrue();
    }

    @Test
    void contextRegex_excludesEveryNonDefaultPort() {
        assertThat(inScope("example.com", "http://example.com:8080/")).isFalse();
        assertThat(inScope("example.com", "https://example.com:8443/")).isFalse();
        assertThat(inScope("example.com", "http://example.com:587/")).isFalse();
        assertThat(inScope("example.com", "http://example.com:22")).isFalse();
        // Default ports are tied to their own scheme.
        assertThat(inScope("example.com", "https://example.com:80/")).isFalse();
        assertThat(inScope("example.com", "http://example.com:443/")).isFalse();
    }

    @Test
    void contextRegex_excludesOtherHostsAndLookalikes() {
        assertThat(inScope("example.com", "https://sub.example.com/")).isFalse();
        assertThat(inScope("example.com", "https://example.com.attacker.test/")).isFalse();
        assertThat(inScope("example.com", "https://exampleXcom/")).isFalse(); // dot is quoted, not "any char"
        assertThat(inScope("example.com", "https://172.20.0.10/")).isFalse();
        assertThat(inScope("example.com", "ftp://example.com/")).isFalse();
    }
}
