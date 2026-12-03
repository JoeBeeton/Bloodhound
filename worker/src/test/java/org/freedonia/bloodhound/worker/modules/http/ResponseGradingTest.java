package org.freedonia.bloodhound.worker.modules.http;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.freedonia.bloodhound.worker.modules.common.OwnResponse;
import org.freedonia.bloodhound.worker.modules.common.OwnResponse.Kind;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class ResponseGradingTest {

    private static FetchResult single(int status, Map<String, List<String>> headers, String offHost) {
        return new FetchResult(
                true, List.of(new FetchResult.Response("https://example.com/", status, headers)), offHost, null, null, null, null);
    }

    static Stream<Arguments> grades() {
        return Stream.of(
                Arguments.of(200, Map.of("content-type", List.of("text/html; charset=utf-8")), null, Kind.HTML_DOCUMENT),
                Arguments.of(200, Map.of("content-type", List.of("application/xhtml+xml")), null, Kind.HTML_DOCUMENT),
                Arguments.of(200, Map.of(), null, Kind.HTML_DOCUMENT),
                Arguments.of(200, Map.of("content-type", List.of("application/json")), null, Kind.NON_HTML),
                Arguments.of(200, Map.of("content-type", List.of("text/plain")), null, Kind.NON_HTML),
                Arguments.of(204, Map.of(), null, Kind.NO_DOCUMENT),
                Arguments.of(301, Map.of(), "https://www.example.com/", Kind.NO_DOCUMENT),
                Arguments.of(302, Map.of(), null, Kind.NO_DOCUMENT),
                Arguments.of(404, Map.of("content-type", List.of("text/html")), null, Kind.NO_DOCUMENT),
                Arguments.of(403, Map.of("server", List.of("nginx")), null, Kind.NO_DOCUMENT),
                Arguments.of(403, Map.of("server", List.of("cloudflare")), null, Kind.NOT_GRADEABLE),
                Arguments.of(403, Map.of("cf-mitigated", List.of("challenge")), null, Kind.NOT_GRADEABLE),
                Arguments.of(200, Map.of("cf-mitigated", List.of("challenge")), null, Kind.NOT_GRADEABLE),
                Arguments.of(429, Map.of(), null, Kind.NOT_GRADEABLE),
                Arguments.of(500, Map.of(), null, Kind.NOT_GRADEABLE),
                Arguments.of(503, Map.of("content-type", List.of("text/html")), null, Kind.NOT_GRADEABLE));
    }

    @ParameterizedTest
    @MethodSource("grades")
    void gradesTheHostsFinalAnswer(int status, Map<String, List<String>> headers, String offHost, Kind expected) {
        assertThat(ResponseGrading.grade(single(status, headers, offHost)).kind()).isEqualTo(expected);
    }

    /** The applicability table itself - one row per rule, so a reclassification is a visible test change. */
    @Test
    void applicabilityTable() {
        Map<String, List<Kind>> expected = Map.ofEntries(
                Map.entry("HEADER_CSP_MISSING", List.of(Kind.HTML_DOCUMENT)),
                Map.entry("HEADER_CSP_WEAK_POLICY", List.of(Kind.HTML_DOCUMENT)),
                Map.entry("HEADER_XFO_MISSING", List.of(Kind.HTML_DOCUMENT)),
                Map.entry("HEADER_REFERRER_POLICY_MISSING", List.of(Kind.HTML_DOCUMENT)),
                Map.entry("HEADER_REFERRER_POLICY_UNSAFE", List.of(Kind.HTML_DOCUMENT)),
                Map.entry("HEADER_PERMISSIONS_POLICY_MISSING", List.of(Kind.HTML_DOCUMENT)),
                Map.entry("HEADER_COOP_MISSING", List.of(Kind.HTML_DOCUMENT)),
                Map.entry("HEADER_XCTO_MISSING", List.of(Kind.HTML_DOCUMENT, Kind.NON_HTML)),
                Map.entry("HEADER_XCTO_INVALID_VALUE", List.of(Kind.HTML_DOCUMENT, Kind.NON_HTML)),
                Map.entry("HEADER_CORP_MISSING", List.of(Kind.HTML_DOCUMENT, Kind.NON_HTML)),
                Map.entry("HEADER_SERVER_BANNER_VERBOSE", List.of(Kind.HTML_DOCUMENT, Kind.NON_HTML, Kind.NO_DOCUMENT)),
                Map.entry("COOKIE_MISSING_SECURE_FLAG", List.of(Kind.HTML_DOCUMENT, Kind.NON_HTML, Kind.NO_DOCUMENT)),
                Map.entry("COOKIE_MISSING_HTTPONLY_FLAG", List.of(Kind.HTML_DOCUMENT, Kind.NON_HTML, Kind.NO_DOCUMENT)),
                Map.entry("COOKIE_MISSING_SAMESITE", List.of(Kind.HTML_DOCUMENT, Kind.NON_HTML, Kind.NO_DOCUMENT)),
                Map.entry("COOKIE_MISSING_HOST_PREFIX", List.of(Kind.HTML_DOCUMENT, Kind.NON_HTML, Kind.NO_DOCUMENT)),
                Map.entry("COOKIE_DOMAIN_TOO_BROAD", List.of(Kind.HTML_DOCUMENT, Kind.NON_HTML, Kind.NO_DOCUMENT)));
        assertThat(ResponseGrading.RULES.keySet()).containsExactlyInAnyOrderElementsOf(expected.keySet());
        expected.forEach((rule, kinds) -> {
            for (Kind kind : Kind.values()) {
                assertThat(ResponseGrading.applies(rule, kind)).as(rule + " on " + kind).isEqualTo(kinds.contains(kind));
            }
        });
        // The other probes are never gated by the main response.
        assertThat(ResponseGrading.applies("HTTP_TRACE_METHOD_ENABLED", Kind.NOT_GRADEABLE)).isTrue();
    }

    @Test
    void onlyNotGradeableLeavesRulesUnevaluated() {
        assertThat(ResponseGrading.unevaluatedRules(Kind.NOT_GRADEABLE)).isEqualTo(ResponseGrading.RULES.keySet());
        assertThat(ResponseGrading.unevaluatedRules(Kind.NO_DOCUMENT)).isEmpty();
        assertThat(ResponseGrading.unevaluatedRules(Kind.NON_HTML)).isEmpty();
        assertThat(ResponseGrading.unevaluatedRules(Kind.HTML_DOCUMENT)).isEmpty();
    }

    @Test
    void sameHostPolicy() {
        assertThat(OwnResponse.sameHost(URI.create("https://example.com/en/"), "example.com")).isTrue();
        assertThat(OwnResponse.sameHost(URI.create("http://EXAMPLE.com./x"), "example.com")).isTrue();
        assertThat(OwnResponse.sameHost(URI.create("https://example.com:8443/"), "example.com")).isTrue();
        assertThat(OwnResponse.sameHost(URI.create("https://www.example.com/"), "example.com")).isFalse();
        assertThat(OwnResponse.sameHost(URI.create("https://example.com/"), "www.example.com")).isFalse();
        assertThat(OwnResponse.sameHost(URI.create("https://example.com.evil.example.net/"), "example.com")).isFalse();
        assertThat(OwnResponse.sameHost(URI.create("ftp://example.com/"), "example.com")).isFalse();
    }
}
