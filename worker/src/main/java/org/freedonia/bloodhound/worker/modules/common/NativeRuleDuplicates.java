package org.freedonia.bloodhound.worker.modules.common;

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The one reviewed table of pass-through scanner results that report exactly what a native rule
 * already reports. ZAP_ALERT_* and NUCLEI_* findings carry their scanner's own ids, so nothing
 * deduplicated them against HEADER_*, COOKIE_*, TLS_NO_HSTS or EXPOSURE_*: a host missing a CSP
 * header got HEADER_CSP_MISSING, ZAP_ALERT_10038 and NUCLEI_http-missing-security-headers, two of
 * them in the scored WEB_APP category on top of the native one.
 *
 * <p>A mapped result is dropped by its mapper (ZapAlertMapper, NucleiFindingMapper), so the native
 * rule is the system of record: it runs for every host (headers/TLS in Tier 1, EXPOSURE_CHECKS in
 * the same Tier 2 deep scan that runs ZAP and nuclei, over the same hosts), carries catalog text,
 * is what compound rules join on, and has tuned applicability (ResponseGrading only judges CSP and
 * friends on HTML documents; nuclei flags them on any response). Dropping at the mapper, not by
 * consulting the native findings, is deliberate: an org that disabled the native rule
 * (org_rule_overrides) has said it does not want that issue reported, and a pass-through duplicate
 * must not bring it back under another name.
 *
 * <p>Only entries where the native rule covers the same condition are here. A pass-through check
 * that is broader or different stays reported - ZAP's CSP policy analysis (10055), its
 * X-Powered-By check (10037, fires without a version where HEADER_SERVER_BANNER_VERBOSE needs one),
 * the non-"missing" sub-alerts of 10020/10035/10038/10054/10063, nuclei's phpinfo-files (probes far
 * more paths than EXPOSURE_PHP_INFO), and nuclei header matchers with no native rule
 * (x-permitted-cross-domain-policies, clear-site-data, cross-origin-embedder-policy).
 *
 * <p>NativeRuleDuplicatesTest checks every native id below against the rules_catalog migrations.
 */
public final class NativeRuleDuplicates {

    /** Whether a ZAP entry applies to every alert of its kind, or only to ones raised on the host's root URL. */
    public enum Scope {
        /** A site-wide header: the native rule's verdict on the host's document response stands for the host. */
        ANY_URL,
        /**
         * Cookies are set by particular endpoints. The native cookie rules only see the root
         * response's redirect chain, so a cookie ZAP saw set on /login is one native never
         * judged - only the alert for a cookie also set at the root is a duplicate.
         */
        ROOT_URL_ONLY
    }

    public record ZapEntry(String nativeRuleId, Scope scope) {}

    /**
     * Keyed by ZAP alertRef ("pluginId" or "pluginId-n" for plugins raising several kinds of
     * alert). Keying on the alertRef, not the plugin id, is what lets "header missing" be dropped
     * while "header malformed" from the same plugin is kept. An alert with no alertRef (a ZAP older
     * than 2.11) only matches the single-alert entries, so the multi-alert plugins fall back to
     * being reported - the safe direction. Ids are from ZAP's published alert list
     * (zaproxy.org/docs/alerts/).
     */
    static final Map<String, ZapEntry> ZAP = Map.ofEntries(
            // 10038-1 "Content Security Policy (CSP) Header Not Set". -2 (obsolete header) and -3
            // (report-only) are different conditions and stay.
            Map.entry("10038-1", new ZapEntry("HEADER_CSP_MISSING", Scope.ANY_URL)),
            // 10020-1 "Missing Anti-clickjacking Header": no X-Frame-Options and no CSP
            // frame-ancestors. HEADER_XFO_MISSING fires whenever X-Frame-Options is absent, so it
            // covers every case ZAP raises. -2..-4 (duplicate, META, malformed) stay.
            Map.entry("10020-1", new ZapEntry("HEADER_XFO_MISSING", Scope.ANY_URL)),
            // 10021 "X-Content-Type-Options Header Missing" (missing, or not "nosniff"):
            // HEADER_XCTO_MISSING and HEADER_XCTO_INVALID_VALUE between them.
            Map.entry("10021", new ZapEntry("HEADER_XCTO_MISSING", Scope.ANY_URL)),
            // 10035-1 "Strict-Transport-Security Header Not Set". TLS_NO_HSTS is the same check on
            // the HTTPS root response. The max-age/malformed/multiple-header variants stay.
            Map.entry("10035-1", new ZapEntry("TLS_NO_HSTS", Scope.ANY_URL)),
            // 10036 "Server Leaks Version Information via 'Server' HTTP Response Header Field" -
            // at ZAP's default threshold only raised when the header carries a version, which is
            // HEADER_SERVER_BANNER_VERBOSE's condition.
            Map.entry("10036", new ZapEntry("HEADER_SERVER_BANNER_VERBOSE", Scope.ANY_URL)),
            // 10063-1 "Permissions Policy Header Not Set". -2 (deprecated Feature-Policy) stays.
            Map.entry("10063-1", new ZapEntry("HEADER_PERMISSIONS_POLICY_MISSING", Scope.ANY_URL)),
            // 10047 "HTTPS Content Available via HTTP": the cleartext URL serves the content
            // instead of redirecting - HTTP_NO_HTTPS_REDIRECT's 2xx case.
            Map.entry("10047", new ZapEntry("HTTP_NO_HTTPS_REDIRECT", Scope.ANY_URL)),
            // 10010 "Cookie No HttpOnly Flag".
            Map.entry("10010", new ZapEntry("COOKIE_MISSING_HTTPONLY_FLAG", Scope.ROOT_URL_ONLY)),
            // 10011 "Cookie Without Secure Flag" (ZAP: HTTPS responses only; native flags any).
            Map.entry("10011", new ZapEntry("COOKIE_MISSING_SECURE_FLAG", Scope.ROOT_URL_ONLY)),
            // 10054-1 "Cookie without SameSite Attribute". -2 (SameSite=None) and -3 (invalid
            // value) are not what COOKIE_MISSING_SAMESITE checks and stay.
            Map.entry("10054-1", new ZapEntry("COOKIE_MISSING_SAMESITE", Scope.ROOT_URL_ONLY)));

    /**
     * Keyed by nuclei template id, or "templateId:matcherName" where one template reports several
     * distinct checks through named matchers. Ids are from the nuclei-templates corpus baked into
     * the worker image (worker/Dockerfile).
     */
    static final Map<String, String> NUCLEI = Map.ofEntries(
            // http-missing-security-headers names one matcher per header it found missing. Only the
            // headers a native rule checks are listed; nuclei raises them on any response, native
            // only where ResponseGrading says the header applies (e.g. CSP on HTML documents).
            Map.entry("http-missing-security-headers:strict-transport-security", "TLS_NO_HSTS"),
            Map.entry("http-missing-security-headers:content-security-policy", "HEADER_CSP_MISSING"),
            Map.entry("http-missing-security-headers:x-frame-options", "HEADER_XFO_MISSING"),
            Map.entry("http-missing-security-headers:x-content-type-options", "HEADER_XCTO_MISSING"),
            Map.entry("http-missing-security-headers:referrer-policy", "HEADER_REFERRER_POLICY_MISSING"),
            Map.entry("http-missing-security-headers:permissions-policy", "HEADER_PERMISSIONS_POLICY_MISSING"),
            Map.entry("http-missing-security-headers:cross-origin-opener-policy", "HEADER_COOP_MISSING"),
            Map.entry("http-missing-security-headers:cross-origin-resource-policy", "HEADER_CORP_MISSING"),
            // GET /.git/config matching "[core]" - EXPOSURE_GIT_CONFIG probes the same file (and
            // more candidate paths), and is the rule the leaked-secret follow-up hangs off.
            Map.entry("git-config", "EXPOSURE_GIT_CONFIG"),
            // GET /.DS_Store - EXPOSURE_DS_STORE probes the same path.
            Map.entry("ds-store-file", "EXPOSURE_DS_STORE"));

    private NativeRuleDuplicates() {}

    /**
     * The native rule a ZAP alert duplicates, if any. {@code alertRef} is preferred; with none,
     * the plugin id is tried, which only matches single-alert plugins (see {@link #ZAP}).
     */
    public static Optional<ZapEntry> forZapAlert(String alertRef, String pluginId) {
        String key = alertRef != null && !alertRef.isBlank() ? alertRef.trim() : pluginId;
        return key == null ? Optional.empty() : Optional.ofNullable(ZAP.get(key));
    }

    /** The native rule a nuclei result duplicates, if any: a per-matcher entry first, then the whole template. */
    public static Optional<String> forNucleiResult(String templateId, String matcherName) {
        if (templateId == null) {
            return Optional.empty();
        }
        if (matcherName != null && !matcherName.isBlank()) {
            String perMatcher = NUCLEI.get(templateId + ":" + matcherName);
            if (perMatcher != null) {
                return Optional.of(perMatcher);
            }
        }
        return Optional.ofNullable(NUCLEI.get(templateId));
    }

    /** Every native rule id this table points at - for the catalog-existence guard. */
    public static Set<String> nativeRuleIds() {
        Set<String> ids = new TreeSet<>(NUCLEI.values());
        ZAP.values().forEach(e -> ids.add(e.nativeRuleId()));
        return ids;
    }
}
