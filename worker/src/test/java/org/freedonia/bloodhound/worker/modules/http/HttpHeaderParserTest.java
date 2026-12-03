package org.freedonia.bloodhound.worker.modules.http;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HttpHeaderParserTest {

    private static List<String> ruleIds(List<RawFinding> findings) {
        return findings.stream().map(RawFinding::ruleId).toList();
    }

    private static Map<String, String> allSecureHeaders() {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("content-security-policy", "default-src 'self'");
        h.put("x-frame-options", "DENY");
        h.put("x-content-type-options", "nosniff");
        h.put("referrer-policy", "strict-origin-when-cross-origin");
        h.put("permissions-policy", "geolocation=()");
        h.put("cross-origin-opener-policy", "same-origin");
        h.put("cross-origin-resource-policy", "same-origin");
        h.put("server", "cloudflare");
        return h;
    }

    @Test
    void allHeadersPresent_noCookies_producesNoFindings() {
        FetchResult result = new FetchResult(true, allSecureHeaders(), List.of());
        assertThat(HttpHeaderParser.parse("example.com", result)).isEmpty();
    }

    @Test
    void allHeadersMissing_flagsAllSevenHeaderRules() {
        FetchResult result = new FetchResult(true, Map.of(), List.of());
        List<String> ids = ruleIds(HttpHeaderParser.parse("example.com", result));
        assertThat(ids)
                .contains(
                        "HEADER_CSP_MISSING",
                        "HEADER_XFO_MISSING",
                        "HEADER_XCTO_MISSING",
                        "HEADER_REFERRER_POLICY_MISSING",
                        "HEADER_PERMISSIONS_POLICY_MISSING",
                        "HEADER_COOP_MISSING",
                        "HEADER_CORP_MISSING");
    }

    @Test
    void cspWithUnsafeInline_flaggedWeakPolicy() {
        Map<String, String> h = allSecureHeaders();
        h.put("content-security-policy", "default-src 'self'; script-src 'self' 'unsafe-inline'");
        FetchResult result = new FetchResult(true, h, List.of());
        List<RawFinding> findings = HttpHeaderParser.parse("example.com", result);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("HEADER_CSP_WEAK_POLICY");
            assertThat(f.severity().name()).isEqualTo("MEDIUM");
            assertThat(f.evidence()).containsEntry("weaknesses", List.of("script-src: unsafe-inline"));
        });
    }

    /**
     * A rules-parity review found unsafe-inline checked against the whole header string,
     * conflating style-src's (inline CSS - common, comparatively low-risk) with script-src's
     * (inline script execution - the actual XSS-relevant weakness this rule exists for).
     */
    @Test
    void cspWithUnsafeInlineOnStyleSrcOnly_notFlaggedWeakPolicy() {
        Map<String, String> h = allSecureHeaders();
        h.put("content-security-policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'");
        FetchResult result = new FetchResult(true, h, List.of());
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).doesNotContain("HEADER_CSP_WEAK_POLICY");
    }

    @Test
    void cspWithUnsafeEval_flaggedWeakPolicy() {
        Map<String, String> h = allSecureHeaders();
        h.put("content-security-policy", "default-src 'self' 'unsafe-eval'");
        FetchResult result = new FetchResult(true, h, List.of());
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).contains("HEADER_CSP_WEAK_POLICY");
    }

    @Test
    void cspWithWildcardScriptSrc_flaggedWeakPolicy() {
        Map<String, String> h = allSecureHeaders();
        h.put("content-security-policy", "default-src 'self'; script-src *");
        FetchResult result = new FetchResult(true, h, List.of());
        List<RawFinding> findings = HttpHeaderParser.parse("example.com", result);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("HEADER_CSP_WEAK_POLICY");
            assertThat(f.evidence()).containsEntry("weaknesses", List.of("script-src: *"));
        });
    }

    @Test
    void cspWithWildcardDefaultSrc_flaggedWeakPolicy() {
        Map<String, String> h = allSecureHeaders();
        h.put("content-security-policy", "default-src *");
        FetchResult result = new FetchResult(true, h, List.of());
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).contains("HEADER_CSP_WEAK_POLICY");
    }

    /** "img-src *" (any image host) is common and benign - must not be confused with a script-src/default-src wildcard. */
    @Test
    void cspWithWildcardImgSrcOnly_notFlaggedWeakPolicy() {
        Map<String, String> h = allSecureHeaders();
        h.put("content-security-policy", "default-src 'self'; img-src *");
        FetchResult result = new FetchResult(true, h, List.of());
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).doesNotContain("HEADER_CSP_WEAK_POLICY");
    }

    /** A wildcard subdomain allowance ("*.example.com") is a specific, scoped source, not the bare "any origin" wildcard. */
    @Test
    void cspWithWildcardSubdomainSource_notFlaggedWeakPolicy() {
        Map<String, String> h = allSecureHeaders();
        h.put("content-security-policy", "script-src 'self' *.example.com");
        FetchResult result = new FetchResult(true, h, List.of());
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).doesNotContain("HEADER_CSP_WEAK_POLICY");
    }

    @Test
    void strictCsp_notFlaggedWeakPolicy() {
        FetchResult result = new FetchResult(true, allSecureHeaders(), List.of());
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).doesNotContain("HEADER_CSP_WEAK_POLICY");
    }

    @Test
    void noCspHeaderAtAll_notFlaggedWeakPolicy_onlyMissing() {
        FetchResult result = new FetchResult(true, Map.of(), List.of());
        List<String> ids = ruleIds(HttpHeaderParser.parse("example.com", result));
        assertThat(ids).contains("HEADER_CSP_MISSING").doesNotContain("HEADER_CSP_WEAK_POLICY");
    }

    @Test
    void verboseServerBanner_withVersionNumber_isFlagged() {
        Map<String, String> h = allSecureHeaders();
        h.put("server", "Apache/2.4.41 (Ubuntu)");
        FetchResult result = new FetchResult(true, h, List.of());
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).contains("HEADER_SERVER_BANNER_VERBOSE");
    }

    @Test
    void bareServerBanner_withoutVersion_isNotFlagged() {
        FetchResult result = new FetchResult(true, allSecureHeaders(), List.of());
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).doesNotContain("HEADER_SERVER_BANNER_VERBOSE");
    }

    @Test
    void cookieMissingAllFlags_flagsAllThreeCookieRules() {
        FetchResult result = new FetchResult(true, allSecureHeaders(), List.of("session_id=abc123; Path=/"));
        List<RawFinding> findings = HttpHeaderParser.parse("example.com", result);
        assertThat(findings)
                .extracting(RawFinding::ruleId)
                .contains("COOKIE_MISSING_SECURE_FLAG", "COOKIE_MISSING_HTTPONLY_FLAG", "COOKIE_MISSING_SAMESITE");
        // Asset is "hostname: cookie-name", not just the cookie name - this
        // module now scans a target's subdomains too, and several hosts can
        // legitimately set same-named cookies, so the hostname must stay in
        // the asset to keep findings from colliding under central-server's
        // (target_id, rule_id, affected_asset) dedup key.
        assertThat(findings).extracting(RawFinding::affectedAsset).contains("example.com: session_id");
    }

    @Test
    void cookieFindingsFromDifferentHosts_haveDistinctAssets() {
        FetchResult result = new FetchResult(true, allSecureHeaders(), List.of("session_id=abc123; Path=/"));
        List<RawFinding> rootFindings = HttpHeaderParser.parse("example.com", result);
        List<RawFinding> subdomainFindings = HttpHeaderParser.parse("portal.example.com", result);
        assertThat(rootFindings)
                .extracting(RawFinding::affectedAsset)
                .contains("example.com: session_id")
                .doesNotContain("portal.example.com: session_id");
        assertThat(subdomainFindings)
                .extracting(RawFinding::affectedAsset)
                .contains("portal.example.com: session_id")
                .doesNotContain("example.com: session_id");
    }

    @Test
    void cookieWithAllFlags_flagsNothing() {
        FetchResult result = new FetchResult(
                true, allSecureHeaders(), List.of("__Host-session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"));
        assertThat(HttpHeaderParser.parse("example.com", result)).isEmpty();
    }

    /**
     * A rules-parity review found the old whole-line substring checks could be suppressed by a
     * cookie NAME or VALUE that merely contains the flag's text - none of these three cookies
     * actually set Secure/HttpOnly/SameSite, but their name/value text alone would have hidden
     * that under the old "contains(...)" check.
     */
    @Test
    void cookieNameOrValueContainingFlagText_stillFlaggedAsMissing() {
        FetchResult result = new FetchResult(
                true,
                allSecureHeaders(),
                List.of(
                        "session=secure_abc123",
                        "insecure_mode=httponly_test",
                        "samesite_pref=1"));
        List<String> ids = ruleIds(HttpHeaderParser.parse("example.com", result));
        assertThat(ids)
                .contains("COOKIE_MISSING_SECURE_FLAG", "COOKIE_MISSING_HTTPONLY_FLAG", "COOKIE_MISSING_SAMESITE");
        // Exactly 3 findings per cookie (9 total) - none of them should also have picked up
        // COOKIE_MISSING_HOST_PREFIX, which only applies once Secure is genuinely present.
        assertThat(ids).hasSize(9).doesNotContain("COOKIE_MISSING_HOST_PREFIX");
    }

    @Test
    void cookiePartiallyFlagged_onlyMissingAttributeReported() {
        FetchResult result =
                new FetchResult(true, allSecureHeaders(), List.of("__Host-session_id=abc123; Secure; HttpOnly"));
        List<String> ids = ruleIds(HttpHeaderParser.parse("example.com", result));
        assertThat(ids).containsExactly("COOKIE_MISSING_SAMESITE");
    }

    @Test
    void secureCookieWithoutHostOrSecurePrefix_flagged() {
        FetchResult result = new FetchResult(
                true, allSecureHeaders(), List.of("session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"));
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).containsExactly("COOKIE_MISSING_HOST_PREFIX");
    }

    @Test
    void secureCookieWithSecurePrefix_notFlagged() {
        FetchResult result = new FetchResult(
                true, allSecureHeaders(), List.of("__Secure-session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"));
        assertThat(HttpHeaderParser.parse("example.com", result)).isEmpty();
    }

    @Test
    void nonSecureCookieMissingPrefix_notDoubleFlagged() {
        // Missing Secure entirely is already COOKIE_MISSING_SECURE_FLAG's job - the prefix check
        // only applies once Secure is present, so this shouldn't also produce a redundant
        // COOKIE_MISSING_HOST_PREFIX finding.
        FetchResult result =
                new FetchResult(true, allSecureHeaders(), List.of("session_id=abc123; HttpOnly; SameSite=Lax"));
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).containsExactly("COOKIE_MISSING_SECURE_FLAG");
    }

    private static FetchResult withCookie(String setCookie) {
        return new FetchResult(true, allSecureHeaders(), List.of(setCookie));
    }

    @Test
    void cookieDomainScopedToParent_flagged() {
        FetchResult result = withCookie(
                "session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Domain=.example.com");
        List<RawFinding> findings = HttpHeaderParser.parse("app.example.com", result);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("COOKIE_DOMAIN_TOO_BROAD");
            assertThat(f.severity().name()).isEqualTo("LOW");
            assertThat(f.affectedAsset()).isEqualTo("app.example.com: session_id");
            assertThat(f.evidence()).containsEntry("domain", ".example.com");
        });
    }

    @Test
    void cookieDomainScopedToParentWithoutLeadingDot_stillFlagged() {
        // The leading dot is optional per modern Cookie spec parsing - Domain=example.com means
        // the exact same thing as Domain=.example.com.
        FetchResult result = withCookie(
                "session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Domain=example.com");
        assertThat(ruleIds(HttpHeaderParser.parse("app.example.com", result))).contains("COOKIE_DOMAIN_TOO_BROAD");
    }

    @Test
    void cookieDomainMatchingExactHost_notFlagged() {
        // Domain=<the exact same host> is just a verbose way of writing the same host-only scope
        // a missing Domain attribute already gives - not actually broader, not a finding.
        FetchResult result = withCookie(
                "session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Domain=app.example.com");
        assertThat(ruleIds(HttpHeaderParser.parse("app.example.com", result))).doesNotContain("COOKIE_DOMAIN_TOO_BROAD");
    }

    @Test
    void cookieWithNoDomainAttribute_notFlagged() {
        FetchResult result = withCookie("session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax");
        assertThat(ruleIds(HttpHeaderParser.parse("app.example.com", result))).doesNotContain("COOKIE_DOMAIN_TOO_BROAD");
    }

    @Test
    void cookieDomainUnrelatedToHost_notFlaggedAsTooBroad() {
        // A Domain attribute naming some other, unrelated domain entirely isn't "broader than
        // this host" in the parent-domain sense this rule checks - browsers themselves reject a
        // cookie whose Domain doesn't match the setting host at all, so this isn't this rule's
        // signal to raise (a different, structural misconfiguration, not scope-too-broad).
        FetchResult result = withCookie(
                "session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Domain=other.net");
        assertThat(ruleIds(HttpHeaderParser.parse("app.example.com", result))).doesNotContain("COOKIE_DOMAIN_TOO_BROAD");
    }

    private static FetchResult withPlainHttp(boolean https, FetchResult.PlainHttpProbe plain) {
        return new FetchResult(https, allSecureHeaders(), List.of(), plain, null);
    }

    private static FetchResult withCors(FetchResult.CorsProbe cors) {
        return new FetchResult(true, allSecureHeaders(), List.of(), null, cors);
    }

    private static FetchResult withTrace(FetchResult.TraceProbe trace) {
        return new FetchResult(true, allSecureHeaders(), List.of(), null, null, trace, null);
    }

    private static FetchResult withOpenRedirect(FetchResult.OpenRedirectProbe openRedirect) {
        return new FetchResult(true, allSecureHeaders(), List.of(), null, null, null, openRedirect);
    }

    @Test
    void traceMethodReturns200_flagged() {
        FetchResult result = withTrace(new FetchResult.TraceProbe(200, true));
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).containsExactly("HTTP_TRACE_METHOD_ENABLED");
    }

    /**
     * Plenty of servers answer any method they don't route with their homepage and a 200. That is
     * not TRACE loop-back, and every such site used to be flagged; only the echoed marker proves it.
     */
    @Test
    void traceMethodReturns200_withoutEchoedMarker_notFlagged() {
        FetchResult result = withTrace(new FetchResult.TraceProbe(200, false));
        assertThat(HttpHeaderParser.parse("example.com", result)).isEmpty();
    }

    @Test
    void traceMethodRejected_notFlagged() {
        FetchResult result = withTrace(new FetchResult.TraceProbe(405, false));
        assertThat(HttpHeaderParser.parse("example.com", result)).isEmpty();
    }

    @Test
    void traceProbeFailed_null_notFlagged() {
        FetchResult result = withTrace(null);
        assertThat(HttpHeaderParser.parse("example.com", result)).isEmpty();
    }

    private static final String PROBE_URL =
            "https://example.com/?redirect=https%3A%2F%2Fbh-open-redirect-probe.invalid%2F";

    private static FetchResult openRedirectAt(String requestUrl, String location) {
        return withOpenRedirect(new FetchResult.OpenRedirectProbe("redirect", location, requestUrl));
    }

    @Test
    void openRedirect_locationIsTheProbeDomain_flaggedMedium() {
        FetchResult result = openRedirectAt(PROBE_URL, "https://bh-open-redirect-probe.invalid/");
        List<RawFinding> findings = HttpHeaderParser.parse("example.com", result);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("HTTP_OPEN_REDIRECT");
            assertThat(f.severity().name()).isEqualTo("MEDIUM");
            assertThat(f.evidence()).containsEntry("paramName", "redirect");
            assertThat(f.evidence()).containsEntry("requestUrl", PROBE_URL);
        });
    }

    /** Shapes a browser treats as off-site to the probe domain. */
    @ParameterizedTest
    @ValueSource(strings = {
        "https://bh-open-redirect-probe.invalid/",
        "HTTPS://BH-OPEN-REDIRECT-PROBE.INVALID/path?x=1",
        "http://bh-open-redirect-probe.invalid",
        "//bh-open-redirect-probe.invalid/",
        "/\\bh-open-redirect-probe.invalid/",
        "\\\\bh-open-redirect-probe.invalid/",
        "https:\\\\bh-open-redirect-probe.invalid\\",
        "  https://bh-open-redirect-probe.invalid/  ",
        "https://bh-open-redirect-probe.invalid./",
        "https://bh-open-redirect-probe.invalid:8443/",
        "https://www.example.com@bh-open-redirect-probe.invalid/",
        "https://sub.bh-open-redirect-probe.invalid/",
        "/\t/bh-open-redirect-probe.invalid/"
    })
    void openRedirect_offSiteToProbeDomain_flagged(String location) {
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", openRedirectAt(PROBE_URL, location))))
                .contains("HTTP_OPEN_REDIRECT");
    }

    /**
     * The redirect shapes behind all 12 open prod findings before this check resolved hosts: each
     * stays on the target's own site and merely keeps the probe value in its query string.
     */
    @ParameterizedTest
    @ValueSource(strings = {
        // apex to www, query kept
        "https://www.example.com/?redirect=https%3A%2F%2Fbh-open-redirect-probe.invalid%2F",
        "https://www.example.com:443/?redirect=https%3A%2F%2Fbh-open-redirect-probe.invalid%2F",
        // param duplicated on the way
        "https://www.example.com/?redirect=https%3A%2F%2Fbh-open-redirect-probe.invalid%2F"
                + "&redirect=https%3A%2F%2Fbh-open-redirect-probe.invalid%2F",
        // subdomain to the main site's section
        "https://www.example.com/careers/?redirect=https%3A%2F%2Fbh-open-redirect-probe.invalid%2F",
        // own login page with a ReturnUrl
        "https://example.com/login?ReturnUrl=%2F%3Fredirect%3Dhttps%253A%252F%252Fbh-open-redirect-probe.invalid%252F",
        "/login?ReturnUrl=%2F%3Fredirect%3Dhttps%253A%252F%252Fbh-open-redirect-probe.invalid%252F",
        // tracking parameter on the apex
        "https://example.com/?kol_redirect_url=https%3A%2F%2Fapp.example.com%2F%3Fredirect%3D"
                + "https%253A%252F%252Fbh-open-redirect-probe.invalid%252F",
        // locale prefix, relative
        "/se/?redirect=https%3A%2F%2Fbh-open-redirect-probe.invalid%2F",
        // probe marker in the path of a same-site URL
        "https://example.com/bh-open-redirect-probe.invalid/",
        // a host that only starts with the marker belongs to someone else, not the probe
        "https://bh-open-redirect-probe.invalid.example.com/",
        // third-party SSO carrying the value inside its own redirect_uri
        "https://login.example-sso.com/authorize?redirect_uri=https%3A%2F%2Fexample.com%2F%3Fredirect%3D"
                + "https%253A%252F%252Fbh-open-redirect-probe.invalid%252F"
    })
    void openRedirect_sameSiteRedirectCarryingTheProbeValue_notFlagged(String location) {
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", openRedirectAt(PROBE_URL, location))))
                .doesNotContain("HTTP_OPEN_REDIRECT");
    }

    @Test
    void openRedirect_relativeLocationResolvedAgainstTheHopThatReturnedIt() {
        // The fetcher followed apex -> www; the www hop then redirected to the probe domain with
        // a protocol-relative URL. Resolution must use the hop's URL, not the original probe URL.
        String hop = "https://www.example.com/?redirect=https%3A%2F%2Fbh-open-redirect-probe.invalid%2F";
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", openRedirectAt(hop, "//bh-open-redirect-probe.invalid/"))))
                .contains("HTTP_OPEN_REDIRECT");
    }

    @Test
    void openRedirect_locationIsOffHostButNotTheProbeDomain_notFlagged() {
        // An off-host 3xx alone isn't enough - a canonical-domain or SSO redirect that fires
        // regardless of the param's value would false-positive here.
        FetchResult result = openRedirectAt(PROBE_URL, "https://login.example-sso.com/");
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).doesNotContain("HTTP_OPEN_REDIRECT");
    }

    @Test
    void openRedirect_missingRequestUrl_notFlagged() {
        FetchResult result = openRedirectAt(null, "https://bh-open-redirect-probe.invalid/");
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).doesNotContain("HTTP_OPEN_REDIRECT");
    }

    @Test
    void openRedirect_probeFailed_null_notFlagged() {
        FetchResult result = withOpenRedirect(null);
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).doesNotContain("HTTP_OPEN_REDIRECT");
    }

    private static FetchResult withReferrerPolicy(String value) {
        Map<String, String> h = allSecureHeaders();
        h.put("referrer-policy", value);
        return new FetchResult(true, h, List.of());
    }

    @Test
    void referrerPolicyUnsafeUrl_flagged() {
        List<RawFinding> findings = HttpHeaderParser.parse("example.com", withReferrerPolicy("unsafe-url"));
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("HEADER_REFERRER_POLICY_UNSAFE");
            assertThat(f.severity().name()).isEqualTo("MEDIUM");
            assertThat(f.evidence()).containsEntry("header", "unsafe-url");
        });
    }

    @Test
    void referrerPolicyUnsafeUrlCaseInsensitive_flagged() {
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", withReferrerPolicy("Unsafe-URL"))))
                .contains("HEADER_REFERRER_POLICY_UNSAFE");
    }

    @Test
    void referrerPolicyUnsafeUrlAsFallbackEntry_stillFlagged() {
        // Referrer-Policy supports a comma-separated fallback list - unsafe-url anywhere in it
        // means some (older) browser will honor it, not just an exact single-token match.
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", withReferrerPolicy("no-referrer, unsafe-url"))))
                .contains("HEADER_REFERRER_POLICY_UNSAFE");
    }

    @Test
    void referrerPolicySafeValue_notFlagged() {
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", withReferrerPolicy("strict-origin-when-cross-origin"))))
                .doesNotContain("HEADER_REFERRER_POLICY_UNSAFE");
    }

    @Test
    void referrerPolicyMissing_notFlaggedAsUnsafe_onlyAsMissing() {
        Map<String, String> h = allSecureHeaders();
        h.remove("referrer-policy");
        FetchResult result = new FetchResult(true, h, List.of());
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result)))
                .contains("HEADER_REFERRER_POLICY_MISSING")
                .doesNotContain("HEADER_REFERRER_POLICY_UNSAFE");
    }

    @Test
    void referrerPolicySimilarButNotUnsafeUrlToken_notFlagged() {
        // "unsafe-url" as a value must be matched as a whole token, not a substring - a real (if
        // unlikely) custom/future policy name merely containing it should not false-positive.
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", withReferrerPolicy("not-unsafe-url-ish"))))
                .doesNotContain("HEADER_REFERRER_POLICY_UNSAFE");
    }

    private static FetchResult withXcto(String value) {
        Map<String, String> h = allSecureHeaders();
        h.put("x-content-type-options", value);
        return new FetchResult(true, h, List.of());
    }

    @Test
    void xctoInvalidValue_flagged() {
        List<RawFinding> findings = HttpHeaderParser.parse("example.com", withXcto("sniff"));
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("HEADER_XCTO_INVALID_VALUE");
            assertThat(f.severity().name()).isEqualTo("LOW");
            assertThat(f.evidence()).containsEntry("header", "sniff");
        });
        assertThat(ruleIds(findings)).doesNotContain("HEADER_XCTO_MISSING");
    }

    @Test
    void xctoNosniff_notFlagged() {
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", withXcto("nosniff"))))
                .doesNotContain("HEADER_XCTO_INVALID_VALUE");
    }

    @Test
    void xctoNosniffCaseInsensitive_notFlagged() {
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", withXcto("NoSniff"))))
                .doesNotContain("HEADER_XCTO_INVALID_VALUE");
    }

    @Test
    void xctoMissing_flaggedAsMissingNotInvalidValue() {
        Map<String, String> h = allSecureHeaders();
        h.remove("x-content-type-options");
        FetchResult result = new FetchResult(true, h, List.of());
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result)))
                .contains("HEADER_XCTO_MISSING")
                .doesNotContain("HEADER_XCTO_INVALID_VALUE");
    }

    @Test
    void contentServedOverCleartext_flaggedMedium() {
        List<RawFinding> findings = HttpHeaderParser.parse(
                "example.com", withPlainHttp(true, new FetchResult.PlainHttpProbe(200, null)));
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("HTTP_NO_HTTPS_REDIRECT");
            assertThat(f.severity()).isEqualTo(org.freedonia.bloodhound.common.findings.Severity.MEDIUM);
            assertThat(f.evidence()).containsEntry("httpStatus", 200);
        });
    }

    @Test
    void firstHopRedirectsToAnotherCleartextUrl_flaggedLow() {
        List<RawFinding> findings = HttpHeaderParser.parse(
                "example.com", withPlainHttp(true, new FetchResult.PlainHttpProbe(301, "http://www.example.com/")));
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("HTTP_NO_HTTPS_REDIRECT");
            assertThat(f.severity()).isEqualTo(org.freedonia.bloodhound.common.findings.Severity.LOW);
            assertThat(f.evidence()).containsEntry("location", "http://www.example.com/");
        });
    }

    @Test
    void redirectStraightToHttps_notFlagged() {
        assertThat(ruleIds(HttpHeaderParser.parse(
                        "example.com", withPlainHttp(true, new FetchResult.PlainHttpProbe(301, "https://example.com/")))))
                .doesNotContain("HTTP_NO_HTTPS_REDIRECT");
        assertThat(ruleIds(HttpHeaderParser.parse(
                        "example.com", withPlainHttp(true, new FetchResult.PlainHttpProbe(308, "HTTPS://Example.com/x")))))
                .doesNotContain("HTTP_NO_HTTPS_REDIRECT");
    }

    /** Nothing on port 80 is the ideal; HTTPS-unreachable is the TLS module's problem; errors say nothing. */
    @Test
    void noCleartextListener_orNoHttps_orErrorStatus_notFlagged() {
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", withPlainHttp(true, null))))
                .doesNotContain("HTTP_NO_HTTPS_REDIRECT");
        assertThat(ruleIds(HttpHeaderParser.parse(
                        "example.com", withPlainHttp(false, new FetchResult.PlainHttpProbe(200, null)))))
                .doesNotContain("HTTP_NO_HTTPS_REDIRECT");
        assertThat(ruleIds(HttpHeaderParser.parse(
                        "example.com", withPlainHttp(true, new FetchResult.PlainHttpProbe(403, null)))))
                .doesNotContain("HTTP_NO_HTTPS_REDIRECT");
    }

    @Test
    void corsReflectsProbeOriginWithCredentials_flaggedHigh() {
        List<RawFinding> findings = HttpHeaderParser.parse(
                "example.com",
                withCors(new FetchResult.CorsProbe(HttpHeaderFetcher.CORS_PROBE_ORIGIN, "true")));
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("CORS_CREDENTIALED_ORIGIN_REFLECTION");
            assertThat(f.severity()).isEqualTo(org.freedonia.bloodhound.common.findings.Severity.HIGH);
            assertThat(f.evidence()).containsEntry("allowOrigin", HttpHeaderFetcher.CORS_PROBE_ORIGIN);
        });
    }

    @Test
    void corsReflectsOriginCaseInsensitively_stillFlagged() {
        List<RawFinding> findings = HttpHeaderParser.parse(
                "example.com",
                withCors(new FetchResult.CorsProbe(HttpHeaderFetcher.CORS_PROBE_ORIGIN.toUpperCase(), "TRUE")));
        assertThat(ruleIds(findings)).contains("CORS_CREDENTIALED_ORIGIN_REFLECTION");
    }

    /** A bare wildcard can never carry credentials per the CORS spec itself - not the same attack, not flagged. */
    @Test
    void corsWildcardWithoutCredentials_notFlagged() {
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", withCors(new FetchResult.CorsProbe("*", null)))))
                .doesNotContain("CORS_CREDENTIALED_ORIGIN_REFLECTION");
    }

    /** Reflects the probe origin, but never actually sends credentials:true - not exploitable the same way. */
    @Test
    void corsReflectsOriginButNoCredentialsHeader_notFlagged() {
        assertThat(ruleIds(HttpHeaderParser.parse(
                        "example.com", withCors(new FetchResult.CorsProbe(HttpHeaderFetcher.CORS_PROBE_ORIGIN, null)))))
                .doesNotContain("CORS_CREDENTIALED_ORIGIN_REFLECTION");
    }

    /** A specific, real allowlisted origin with credentials:true is a deliberate, legitimate config, not a reflection. */
    @Test
    void corsAllowsOneRealOriginWithCredentials_notFlagged() {
        assertThat(ruleIds(HttpHeaderParser.parse(
                        "example.com", withCors(new FetchResult.CorsProbe("https://app.example.com", "true")))))
                .doesNotContain("CORS_CREDENTIALED_ORIGIN_REFLECTION");
    }

    @Test
    void noCorsProbeResult_notFlagged() {
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", withCors(null))))
                .doesNotContain("CORS_CREDENTIALED_ORIGIN_REFLECTION");
    }

    // ---- VERSION_LIKE was \\d+\\.\\d+, quadratic on a long digit run; it is now \\d\\.\\d,
    // which answers find() identically. Both halves of that claim:

    @Test
    void serverBannerOfThreeHundredThousandDigits_isParsedInMilliseconds() {
        Map<String, String> h = allSecureHeaders();
        h.put("server", "1".repeat(300_000));
        h.put("x-powered-by", "9".repeat(50_000) + ".");
        FetchResult result = new FetchResult(true, h, List.of());
        HttpHeaderParser.parse("example.com", new FetchResult(true, allSecureHeaders(), List.of())); // warm-up

        long start = System.nanoTime();
        List<String> ids = ruleIds(HttpHeaderParser.parse("example.com", result));
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        assertThat(ids).doesNotContain("HEADER_SERVER_BANNER_VERBOSE");
        assertThat(elapsedMs).isLessThan(1_000);
    }

    // ---- response selection: which of the host's responses is graded ----

    private static final List<String> DOCUMENT_ONLY_RULES = List.of(
            "HEADER_CSP_MISSING",
            "HEADER_XFO_MISSING",
            "HEADER_REFERRER_POLICY_MISSING",
            "HEADER_PERMISSIONS_POLICY_MISSING",
            "HEADER_COOP_MISSING");

    private static FetchResult.Response response(String url, int status, String... headerPairs) {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        for (int i = 0; i + 1 < headerPairs.length; i += 2) {
            headers.computeIfAbsent(headerPairs[i], k -> new java.util.ArrayList<>()).add(headerPairs[i + 1]);
        }
        return new FetchResult.Response(url, status, headers);
    }

    private static FetchResult chain(String offHostRedirect, FetchResult.Response... responses) {
        return new FetchResult(true, List.of(responses), offHostRedirect, null, null, null, null);
    }

    /**
     * The headline bug: shop.example.com 301s to a third-party sign-in page. That page's missing
     * headers and its cookies used to be reported as shop.example.com's - and again for every
     * other subdomain redirecting there. Now the destination is never requested, the host served
     * no document, and only what it set itself on its own 301 is judged.
     */
    @Test
    void offHostRedirectAtFirstHop_noDocumentRules_onlyTheHostsOwnCookieAndBanner() {
        FetchResult result = chain(
                "https://login.idp.example.net/authorize",
                response("https://shop.example.com/", 301,
                        "Location", "https://login.idp.example.net/authorize",
                        "Server", "nginx/1.18.0",
                        "Set-Cookie", "lb=1"));

        HttpHeaderParser.Evaluation evaluation = HttpHeaderParser.evaluate("shop.example.com", result);

        assertThat(ruleIds(evaluation.findings())).doesNotContainAnyElementsOf(DOCUMENT_ONLY_RULES)
                .doesNotContain("HEADER_XCTO_MISSING", "HEADER_CORP_MISSING", "HEADER_CSP_WEAK_POLICY")
                .contains("HEADER_SERVER_BANNER_VERBOSE", "COOKIE_MISSING_SECURE_FLAG");
        assertThat(evaluation.findings())
                .filteredOn(f -> f.ruleId().equals("COOKIE_MISSING_SECURE_FLAG"))
                .singleElement()
                .satisfies(f -> {
                    assertThat(f.affectedAsset()).isEqualTo("shop.example.com: lb");
                    assertThat(f.evidence()).containsEntry("redirectsTo", "https://login.idp.example.net/authorize");
                });
        // Evaluated: a host that now cleanly redirects away should see its old document findings resolve.
        assertThat(evaluation.unevaluatedRules()).isEmpty();
        assertThat(evaluation.response())
                .containsEntry("graded", "NO_DOCUMENT")
                .containsEntry("redirectsTo", "https://login.idp.example.net/authorize");
    }

    /** apex -> www is off-host: www is scanned in its own right, and grading it here duplicated its findings. */
    @Test
    void apexToWww_isTreatedAsOffHost() {
        FetchResult result = chain(
                "https://www.example.com/", response("https://example.com/", 301, "Location", "https://www.example.com/"));

        assertThat(HttpHeaderParser.parse("example.com", result)).isEmpty();
    }

    @Test
    void sameHostRedirectChain_gradesTheDocumentItEndsOn_andReadsCookiesFromEveryHop() {
        FetchResult result = chain(
                null,
                response("https://example.com/", 302, "Location", "/en/", "Set-Cookie", "locale=en; Secure; HttpOnly; SameSite=Lax"),
                response("https://example.com/en/", 200, "Content-Type", "text/html; charset=utf-8",
                        "X-Frame-Options", "DENY", "Set-Cookie", "sid=1"));

        List<RawFinding> findings = HttpHeaderParser.parse("example.com", result);

        assertThat(ruleIds(findings)).contains("HEADER_CSP_MISSING").doesNotContain("HEADER_XFO_MISSING");
        assertThat(findings).extracting(RawFinding::affectedAsset)
                .contains("example.com: locale", "example.com: sid");
        // locale is Secure, so it gets only the prefix nudge; sid gets the flag findings.
        assertThat(findings).filteredOn(f -> f.ruleId().equals("COOKIE_MISSING_SECURE_FLAG"))
                .extracting(RawFinding::affectedAsset)
                .containsExactly("example.com: sid");
    }

    /** A cookie the host set on its own hop is its cookie, even though the chain then left the host. */
    @Test
    void chainEndingOffHost_afterSameHostHopThatSetACookie_keepsTheCookie_dropsDocumentRules() {
        FetchResult result = chain(
                "https://sso.example.net/login",
                response("http://app.example.com/", 301, "Location", "https://app.example.com/", "Set-Cookie", "first=1"),
                response("https://app.example.com/", 302, "Location", "https://sso.example.net/login"));

        List<RawFinding> findings = HttpHeaderParser.parse("app.example.com", result);

        assertThat(ruleIds(findings)).doesNotContainAnyElementsOf(DOCUMENT_ONLY_RULES)
                .contains("COOKIE_MISSING_SECURE_FLAG");
        assertThat(findings).extracting(RawFinding::affectedAsset).containsOnly("app.example.com: first");
    }

    /** A browser keeps the later of two same-named cookies; two lines under one asset key used to collide at ingestion. */
    @Test
    void sameCookieSetOnTwoHops_laterOneWins_oneFindingPerName() {
        FetchResult result = chain(
                null,
                response("https://example.com/", 302, "Location", "/home", "Set-Cookie", "sid=old"),
                response("https://example.com/home", 200, "Set-Cookie", "sid=new; Secure; HttpOnly; SameSite=Lax"));

        List<String> ids = ruleIds(HttpHeaderParser.parse("example.com", result));

        assertThat(ids).doesNotContain("COOKIE_MISSING_SECURE_FLAG", "COOKIE_MISSING_HTTPONLY_FLAG", "COOKIE_MISSING_SAMESITE");
        assertThat(ids).filteredOn("COOKIE_MISSING_HOST_PREFIX"::equals).hasSize(1);
    }

    @ParameterizedTest
    @ValueSource(ints = {500, 502, 503, 504, 429})
    void serverErrorOrRateLimit_judgesNothingFromTheMainFetch_andListsThoseRulesUnevaluated(int status) {
        FetchResult result = chain(null, response("https://example.com/", status, "Server", "Apache/2.4.1", "Set-Cookie", "x=1"));

        HttpHeaderParser.Evaluation evaluation = HttpHeaderParser.evaluate("example.com", result);

        assertThat(evaluation.findings()).isEmpty();
        assertThat(evaluation.unevaluatedRules()).containsExactlyInAnyOrderElementsOf(ResponseGrading.RULES.keySet());
    }

    /** The separate probes still evaluate an ungradeable host - only main-fetch rules are protected. */
    @Test
    void notGradeableHost_otherProbesStillReport() {
        FetchResult result = new FetchResult(
                true, List.of(response("https://example.com/", 503)), null, null,
                new FetchResult.CorsProbe(HttpHeaderFetcher.CORS_PROBE_ORIGIN, "true"), null, null);

        HttpHeaderParser.Evaluation evaluation = HttpHeaderParser.evaluate("example.com", result);

        assertThat(ruleIds(evaluation.findings())).containsExactly("CORS_CREDENTIALED_ORIGIN_REFLECTION");
        assertThat(evaluation.unevaluatedRules()).doesNotContain("CORS_CREDENTIALED_ORIGIN_REFLECTION");
    }

    @Test
    void wafChallenge_isNotGradeable_evenOn2xx() {
        FetchResult result = chain(null, response("https://example.com/", 202, "x-amzn-waf-action", "challenge"));

        HttpHeaderParser.Evaluation evaluation = HttpHeaderParser.evaluate("example.com", result);

        assertThat(evaluation.findings()).isEmpty();
        assertThat(evaluation.unevaluatedRules()).contains("HEADER_CSP_MISSING");
    }

    /** A stable 404 or plain 403 at / is evaluated-no-document: pinning stale document findings forever is also wrong. */
    @ParameterizedTest
    @ValueSource(ints = {401, 403, 404, 410})
    void clientError_isEvaluatedNoDocument(int status) {
        FetchResult result = chain(null, response("https://example.com/", status, "Content-Type", "text/html"));

        HttpHeaderParser.Evaluation evaluation = HttpHeaderParser.evaluate("example.com", result);

        assertThat(evaluation.findings()).isEmpty();
        assertThat(evaluation.unevaluatedRules()).isEmpty();
    }

    @Test
    void forbiddenFromABlockingCdnEdge_isNotGradeable() {
        FetchResult result = chain(null, response("https://example.com/", 403, "Server", "AkamaiGHost"));

        assertThat(HttpHeaderParser.evaluate("example.com", result).unevaluatedRules()).isNotEmpty();
    }

    @Test
    void json200_onlyTheAnyBodyRulesApply() {
        FetchResult result = chain(null, response("https://api.example.com/", 200, "Content-Type", "application/json"));

        List<String> ids = ruleIds(HttpHeaderParser.parse("api.example.com", result));

        assertThat(ids).containsExactlyInAnyOrder("HEADER_XCTO_MISSING", "HEADER_CORP_MISSING");
    }

    @Test
    void multipleCspHeaders_presenceSatisfiedAndEveryPolicyConsidered() {
        // Second policy is weak, first is strict: a script must pass both, so inline script is blocked.
        FetchResult strictFirst = chain(null, response("https://example.com/", 200,
                "Content-Security-Policy", "script-src 'self'",
                "Content-Security-Policy", "default-src * 'unsafe-inline'"));
        assertThat(ruleIds(HttpHeaderParser.parse("example.com", strictFirst)))
                .doesNotContain("HEADER_CSP_MISSING", "HEADER_CSP_WEAK_POLICY");

        // Both policies allow unsafe-eval: the weakness is real whichever header carries it first.
        FetchResult bothWeak = chain(null, response("https://example.com/", 200,
                "Content-Security-Policy", "frame-ancestors 'none'",
                "Content-Security-Policy", "script-src 'self' 'unsafe-eval'"));
        List<RawFinding> findings = HttpHeaderParser.parse("example.com", bothWeak);
        assertThat(findings).filteredOn(f -> f.ruleId().equals("HEADER_CSP_WEAK_POLICY")).singleElement()
                .satisfies(f -> assertThat(f.evidence()).containsEntry("weaknesses", List.of("script-src: unsafe-eval")));
    }

    @Test
    void repeatedXctoNosniff_isValid() {
        FetchResult result = chain(null, response("https://example.com/", 200,
                "X-Content-Type-Options", "nosniff", "X-Content-Type-Options", "nosniff"));

        assertThat(ruleIds(HttpHeaderParser.parse("example.com", result))).doesNotContain("HEADER_XCTO_INVALID_VALUE");
    }

    @Test
    void versionLikeBanners_areClassifiedExactlyAsBefore() {
        java.util.regex.Pattern original = java.util.regex.Pattern.compile("\\d+\\.\\d+");
        for (String banner : List.of(
                "Apache/2.4.41 (Ubuntu)", "nginx/1.18.0", "PHP/7.4.3", "Microsoft-IIS/10.0", "openresty/1.21.4.1",
                "cloudflare", "nginx", "Apache", "gws", "AmazonS3", "Server 2", "v2", "1.", ".5", "1 . 5", "10.x",
                "build 20240101", "a1.b2", "0.0", "ECS (dcb/7F84)", "Jetty(9.4.z-SNAPSHOT)", "Jetty(9.4.51.v20230217)")) {
            Map<String, String> h = allSecureHeaders();
            h.put("server", banner);
            boolean flagged = ruleIds(HttpHeaderParser.parse("example.com", new FetchResult(true, h, List.of())))
                    .contains("HEADER_SERVER_BANNER_VERBOSE");

            assertThat(flagged).as(banner).isEqualTo(original.matcher(banner).find());
        }
    }
}
