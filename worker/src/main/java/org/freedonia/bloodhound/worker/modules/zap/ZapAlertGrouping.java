package org.freedonia.bloodhound.worker.modules.zap;

import java.util.Set;

/**
 * Which ZAP alerts describe the host rather than the URL they happened to be raised on.
 *
 * <p>ZAP raises a passive alert once per response it sees, so a header the server never sends
 * became one finding per crawled URL - up to a dozen identical findings per host, each scored in
 * WEB_APP. The plugins below check response headers (or, for 10106, the site's transport as a
 * whole): configuration that lives in the server, framework or CDN, where "missing on /a, /b and
 * /c" is one issue. Their alerts become one finding per plugin per host, the affected URLs listed
 * in evidence.
 *
 * <p>The criterion is an explicit list, not a plugin-id range or the absence of a param/attack:
 * ZAP's passive and active ids interleave (10045, 10095, 10104 are active; 90003, 90022 passive),
 * cookie and header alerts carry a param, and plenty of passive alerts are about page content -
 * 10003 Vulnerable JS Library names a different library per URL in "other", 10027 quotes different
 * comments per page, 10202 is per form. Anything not listed keeps one finding per plugin per URL,
 * as before, so no injection/active finding and no plugin added to ZAP later is merged by default.
 *
 * <p>Ids are from ZAP's published alert list (zaproxy.org/docs/alerts/). V129 rewrites existing
 * open findings of the {@link #SITE_WIDE} plugins to the per-host asset; ZapAlertGroupingTest pins
 * that the migration's plugin list matches this one.
 */
final class ZapAlertGrouping {

    enum Mode {
        /** One finding per plugin per URL - the default. */
        PER_URL,
        /** One finding per plugin per host; asset is the hostname. */
        SITE_WIDE,
        /** One finding per plugin per cookie per host; asset is "host: cookieName", the native cookie rules' shape. */
        PER_COOKIE
    }

    static final Set<String> SITE_WIDE = Set.of(
            "10019", // Content-Type Header Missing
            "10020", // Anti-clickjacking header (missing / duplicate / META / malformed)
            "10021", // X-Content-Type-Options Header Missing
            "10035", // Strict-Transport-Security header (missing / max-age / malformed ...)
            "10036", // Server Leaks Version Information via "Server" header
            "10037", // Server Leaks Information via "X-Powered-By" header
            "10038", // Content Security Policy (CSP) Header Not Set / obsolete / report-only
            "10039", // X-Backend-Server Header Information Leak
            "10049", // Storable and Cacheable Content (cache-control policy)
            "10052", // X-ChromeLogger-Data (XCOLD) Header Information Leak
            "10055", // CSP policy analysis (wildcard, unsafe-inline, ...) - a header, set site-wide
            "10056", // X-Debug-Token Information Leak
            "10061", // X-AspNet-Version Response Header
            "10063", // Permissions Policy Header Not Set / deprecated Feature-Policy
            "10098", // Cross-Domain Misconfiguration (CORS response headers)
            "10106", // HTTP Only Site - the site has no HTTPS at all
            "90004", // Insufficient Site Isolation Against Spectre (CORP/COEP/COOP headers)
            "90033"); // Loosely Scoped Cookie (cookie Domain attribute; param not reliably the cookie name)

    /** ZAP's cookie rules put the cookie name (never its value) in "param". */
    static final Set<String> PER_COOKIE = Set.of(
            "10010", // Cookie No HttpOnly Flag
            "10011", // Cookie Without Secure Flag
            "10054"); // Cookie without / with None / with invalid SameSite attribute

    private ZapAlertGrouping() {}

    static Mode modeFor(String pluginId) {
        if (pluginId == null) {
            return Mode.PER_URL; // Set.of(...).contains(null) throws
        }
        if (SITE_WIDE.contains(pluginId)) {
            return Mode.SITE_WIDE;
        }
        return PER_COOKIE.contains(pluginId) ? Mode.PER_COOKIE : Mode.PER_URL;
    }
}
