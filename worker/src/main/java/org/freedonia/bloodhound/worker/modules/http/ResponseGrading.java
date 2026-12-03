package org.freedonia.bloodhound.worker.modules.http;

import java.util.Map;
import java.util.Set;
import org.freedonia.bloodhound.worker.modules.common.OwnResponse;
import org.freedonia.bloodhound.worker.modules.common.OwnResponse.Grade;
import org.freedonia.bloodhound.worker.modules.common.OwnResponse.Kind;

/**
 * Pure decisions about the main fetch's redirect chain: what kind of answer the scanned host
 * gave to {@code GET /}, and which header rules that answer can be graded for. No network calls.
 *
 * <p>Why this exists: the main fetch used to follow up to five redirects to anywhere and grade
 * whatever page it landed on as the scanned host's. A subdomain that 301s to {@code www}, or to a
 * third-party sign-in page, was reported with the destination's missing headers and cookies -
 * once per redirecting subdomain - and 404 pages, WAF challenges and JSON APIs were graded for
 * CSP and X-Frame-Options, which only mean something on an HTML document.
 *
 * <p>Response selection, implemented by {@link HttpHeaderFetcher} and assumed here: redirects are
 * followed only while they stay on the scanned hostname (scheme and path may change, so
 * {@code http://host/} to {@code https://host/en/} is followed). The first redirect to any other
 * hostname ends the chain and is recorded, not requested. {@code www.example.com} and
 * {@code example.com} count as different hosts: each is scanned in its own right when it is in
 * scope, and grading the other one's page under this host's name is exactly the duplication this
 * fixes. The graded response is the chain's last one - the host's own final answer.
 */
public final class ResponseGrading {

    private ResponseGrading() {}

    /**
     * Which graded-response kinds (shared with TECH_FINGERPRINT and DOCUMENT_METADATA - see
     * {@link OwnResponse.Kind} for what each means) a header rule can be judged on.
     */
    public enum Applies {
        /** Only a successfully served HTML document. */
        HTML_ONLY(Set.of(Kind.HTML_DOCUMENT)),
        /** Any successfully served body, HTML or not. */
        ANY_BODY(Set.of(Kind.HTML_DOCUMENT, Kind.NON_HTML)),
        /**
         * Anything the host itself sent, read from every same-host response in the chain - a
         * redirect and a 404 set cookies and send a Server banner just as a page does. Not judged
         * on a NOT_GRADEABLE run: a CDN's 503 or challenge page carries the CDN's banner and none
         * of the origin's cookies, so their absence there says nothing.
         */
        HOST_RESPONSES(Set.of(Kind.HTML_DOCUMENT, Kind.NON_HTML, Kind.NO_DOCUMENT));

        private final Set<Kind> kinds;

        Applies(Set<Kind> kinds) {
            this.kinds = kinds;
        }

        public boolean appliesTo(Kind kind) {
            return kinds.contains(kind);
        }
    }

    /**
     * Every rule decided from the main fetch, with where it applies and why. Rules decided from the
     * module's other probes (HTTP_NO_HTTPS_REDIRECT, CORS_CREDENTIALED_ORIGIN_REFLECTION,
     * HTTP_TRACE_METHOD_ENABLED, HTTP_OPEN_REDIRECT) are not here: each makes its own request and
     * is unaffected by which response the main fetch grades.
     */
    public static final Map<String, Applies> RULES = Map.ofEntries(
            // CSP restricts what a rendered document may load and run; a JSON body runs nothing.
            Map.entry("HEADER_CSP_MISSING", Applies.HTML_ONLY),
            Map.entry("HEADER_CSP_WEAK_POLICY", Applies.HTML_ONLY),
            // Clickjacking needs a page to frame; a non-HTML response is not rendered as one.
            Map.entry("HEADER_XFO_MISSING", Applies.HTML_ONLY),
            // nosniff stops a browser reinterpreting a body as script/HTML - most valuable on non-HTML bodies.
            Map.entry("HEADER_XCTO_MISSING", Applies.ANY_BODY),
            Map.entry("HEADER_XCTO_INVALID_VALUE", Applies.ANY_BODY),
            // Governs the Referer sent by navigations and subresource loads a document starts.
            Map.entry("HEADER_REFERRER_POLICY_MISSING", Applies.HTML_ONLY),
            Map.entry("HEADER_REFERRER_POLICY_UNSAFE", Applies.HTML_ONLY),
            // Feature policy for a browsing context; only a document creates one.
            Map.entry("HEADER_PERMISSIONS_POLICY_MISSING", Applies.HTML_ONLY),
            // Browsing-context-group isolation of a top-level document.
            Map.entry("HEADER_COOP_MISSING", Applies.HTML_ONLY),
            // Blocks cross-origin no-cors loads of the response itself - JSON/images as much as pages.
            Map.entry("HEADER_CORP_MISSING", Applies.ANY_BODY),
            // The host's own software banner, on whatever it answered with.
            Map.entry("HEADER_SERVER_BANNER_VERBOSE", Applies.HOST_RESPONSES),
            // Cookies the host itself set, on any of its own responses.
            Map.entry("COOKIE_MISSING_SECURE_FLAG", Applies.HOST_RESPONSES),
            Map.entry("COOKIE_MISSING_HTTPONLY_FLAG", Applies.HOST_RESPONSES),
            Map.entry("COOKIE_MISSING_SAMESITE", Applies.HOST_RESPONSES),
            Map.entry("COOKIE_MISSING_HOST_PREFIX", Applies.HOST_RESPONSES),
            Map.entry("COOKIE_DOMAIN_TOO_BROAD", Applies.HOST_RESPONSES));

    /** Whether {@code ruleId} is judged for a host whose graded response is {@code kind}. Rules not in {@link #RULES} are always judged. */
    public static boolean applies(String ruleId, Kind kind) {
        Applies applies = RULES.get(ruleId);
        return applies == null || applies.appliesTo(kind);
    }

    /**
     * Rules whose open findings this run must not resolve: every main-fetch rule when the response
     * was NOT_GRADEABLE, none otherwise. A rule that merely does not apply (CSP on JSON, anything
     * document-level on an off-host redirect) is NOT listed - that host was evaluated and serves no
     * document, so an old finding for it should resolve.
     */
    public static Set<String> unevaluatedRules(Kind kind) {
        return kind == Kind.NOT_GRADEABLE ? RULES.keySet() : Set.of();
    }

    /**
     * The host's own last response, classified by the shared {@link OwnResponse#classify} so this
     * module, TECH_FINGERPRINT and DOCUMENT_METADATA agree on what counts as a gradeable answer.
     */
    public static Grade grade(FetchResult result) {
        FetchResult.Response last = result.last();
        return OwnResponse.classify(last.status(), last::first, result.offHostRedirect() != null);
    }
}
