package org.freedonia.bloodhound.worker.modules.fingerprint;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import org.freedonia.bloodhound.worker.modules.common.OwnResponse;
import org.junit.jupiter.api.Test;

/**
 * Which responses a host's fingerprint is built from (TechFetchResult#fromOwnChain): only the
 * host's own, along same-host redirects - never a redirect destination's.
 */
class TechAttributionTest {

    /** A redirect stub that happens to mention another site's stack - a real "Moved" page often embeds the destination link. */
    private static final String REDIRECT_STUB =
            "<html><a href=\"https://www.example.com/wp-content/themes/x/style.css?ver=1.0\">moved</a>"
                    + "<script src=\"https://www.example.com/js/jquery-1.12.4.min.js\"></script></html>";

    private static List<String> names(TechFetchResult result) {
        return TechDecisionLogic.decide(result).stream().map(Technology::name).toList();
    }

    @Test
    void offHostRedirectAtFirstHop_onlyTheRedirectResponsesOwnHeadersAreFingerprinted() {
        TechFetchResult result = TechFetchResult.fromOwnChain(
                List.of(new TechFetchResult.Hop(
                        "https://example.com/",
                        301,
                        Map.of(
                                "Server", List.of("nginx/1.18.0"),
                                "X-Powered-By", List.of("PHP/7.4.3"),
                                "Location", List.of("https://www.example.com/")))),
                REDIRECT_STUB,
                "https://www.example.com/");

        List<Technology> found = TechDecisionLogic.decide(result);
        assertThat(found).extracting(Technology::name).containsExactlyInAnyOrder("nginx", "PHP");
        assertThat(found).anyMatch(t -> t.name().equals("nginx") && "1.18.0".equals(t.version()));
        // Nothing from the destination, nor from the stub body describing it.
        assertThat(result.body()).isNull();
        assertThat(names(result)).doesNotContain("WordPress", "jQuery");
        assertThat(result.redirectsTo()).isEqualTo("https://www.example.com/");
        assertThat(result.grade()).isEqualTo(new OwnResponse.Grade(OwnResponse.Kind.NO_DOCUMENT, "off-host-redirect"));
        assertThat(result.evaluated()).isTrue();
    }

    @Test
    void sameHostChainThenDocument_readsEveryHopsHeadersAndCookiesAndTheFinalBody() {
        TechFetchResult result = TechFetchResult.fromOwnChain(
                List.of(
                        new TechFetchResult.Hop(
                                "http://example.com/",
                                301,
                                Map.of(
                                        "X-Redirect-By", List.of("WordPress"),
                                        "Set-Cookie", List.of("PHPSESSID=abc; Path=/"),
                                        "Location", List.of("https://example.com/en/"))),
                        new TechFetchResult.Hop(
                                "https://example.com/en/",
                                200,
                                Map.of(
                                        "Server", List.of("Apache/2.4.58 (Ubuntu)"),
                                        "Content-Type", List.of("text/html; charset=utf-8")))),
                "<html><script src=\"/js/jquery-3.7.1.min.js\"></script></html>",
                null);

        // WordPress from the first hop's own header, PHP from its cookie, Apache and jQuery from the page.
        assertThat(names(result)).contains("WordPress", "PHP", "Apache", "jQuery");
        assertThat(result.setCookieHeaders()).containsExactly("PHPSESSID=abc; Path=/");
        assertThat(result.finalUrl()).isEqualTo("https://example.com/en/");
        assertThat(result.redirectsTo()).isNull();
        assertThat(result.grade().kind()).isEqualTo(OwnResponse.Kind.HTML_DOCUMENT);
    }

    @Test
    void notGradeableResponse_isMarkedUnevaluatedSoTheStoredFingerprintIsKept() {
        TechFetchResult challenge = TechFetchResult.fromOwnChain(
                List.of(new TechFetchResult.Hop(
                        "https://example.com/", 403, Map.of("Server", List.of("cloudflare"), "cf-mitigated", List.of("challenge")))),
                "<html>Just a moment...</html>",
                null);
        TechFetchResult down = TechFetchResult.fromOwnChain(
                List.of(new TechFetchResult.Hop("https://example.com/", 503, Map.of())), "maintenance", null);

        assertThat(challenge.evaluated()).isFalse();
        assertThat(challenge.grade().reason()).isEqualTo("waf-challenge");
        assertThat(down.evaluated()).isFalse();
        assertThat(down.grade().reason()).isEqualTo("server-error");
    }

    @Test
    void sameHostRedirectLoop_servesNoDocument_butItsHeadersStillCount() {
        TechFetchResult result = TechFetchResult.fromOwnChain(
                List.of(
                        new TechFetchResult.Hop("https://example.com/", 302, Map.of("Server", List.of("openresty/1.21.4.1"))),
                        new TechFetchResult.Hop("https://example.com/a", 302, Map.of())),
                "loop",
                null);

        assertThat(result.body()).isNull();
        assertThat(result.grade()).isEqualTo(new OwnResponse.Grade(OwnResponse.Kind.NO_DOCUMENT, "redirect"));
        assertThat(names(result)).containsExactly("openresty");
    }
}
