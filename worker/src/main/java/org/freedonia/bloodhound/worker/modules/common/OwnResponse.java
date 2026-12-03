package org.freedonia.bloodhound.worker.modules.common;

import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;

/**
 * The two decisions every module that reads a host's {@code GET /} has to make before it may
 * attribute anything to that host: which redirects still belong to the host ({@link #sameHost}),
 * and what kind of answer the host's own last response was ({@link #classify}). Pure, no network.
 *
 * <p>Why this is shared: HTTP_HEADERS, TECH_FINGERPRINT and DOCUMENT_METADATA each used to follow
 * redirects to any host and report the destination's response under the scanned hostname - an
 * apex 301ing to {@code www}, or a subdomain 302ing to a SaaS sign-in page, was graded,
 * fingerprinted and harvested for documents as if it served that page. HTTP_HEADERS was fixed
 * first; the other two use the same policy so the three modules agree on what a host "served".
 */
public final class OwnResponse {

    private OwnResponse() {}

    /**
     * Same hostname, http or https; path, query and port may change. {@code www.example.com} and
     * {@code example.com} are different hosts on purpose: each is scanned in its own right when it
     * is a known subdomain, and reporting one's page under the other's name is the duplication
     * (and, for a third-party destination, the misattribution) this prevents.
     */
    public static boolean sameHost(URI next, String hostname) {
        if (next == null || hostname == null) {
            return false;
        }
        String scheme = next.getScheme();
        if (scheme == null || !(scheme.equalsIgnoreCase("https") || scheme.equalsIgnoreCase("http"))) {
            return false;
        }
        return next.getHost() != null && normaliseHost(next.getHost()).equals(normaliseHost(hostname));
    }

    public static String normaliseHost(String host) {
        String lower = host.trim().toLowerCase(Locale.ROOT);
        return lower.endsWith(".") ? lower.substring(0, lower.length() - 1) : lower;
    }

    /** What the scanned host's own final answer to {@code GET /} was. */
    public enum Kind {
        /** 2xx HTML (or no Content-Type, which a browser sniffs and may well render): every document-level rule applies. */
        HTML_DOCUMENT,
        /** 2xx with a body that is not HTML (JSON, plain text, an image): only the rules meaningful on any resource apply. */
        NON_HTML,
        /**
         * Evaluated, but the host served no document of its own: an off-host redirect, a redirect
         * with no usable Location or a same-host redirect loop, 204/205, or a 4xx other than the
         * not-gradeable ones below. Document-level findings from an earlier run resolve - the host
         * really does serve no page there now, and pinning them would keep stale findings open
         * for as long as that stays true (a parked 404 apex, a host that now 301s elsewhere).
         */
        NO_DOCUMENT,
        /**
         * Not evaluated this run: 5xx, 429, a WAF/CDN challenge (any status), or a 403 from a CDN
         * edge that blocks by client reputation. These describe the moment or the scanner's own
         * egress address (a shared VPN exit), not the site, so whatever the previous run recorded
         * for the host is kept rather than replaced - otherwise an intermittently-failing host
         * resolves and recreates its findings run after run, resetting first-seen dates. A host
         * that did not answer at all is not here: that is HostFanOut's host-level "not covered".
         */
        NOT_GRADEABLE
    }

    /** The Kind of the host's final answer, plus a short machine-readable reason for metadata/evidence. */
    public record Grade(Kind kind, String reason) {}

    /**
     * Response headers that mark a WAF/bot-management interstitial rather than the site's own
     * answer, whatever the status (AWS WAF challenges are 202s, so a 2xx alone proves nothing).
     */
    private static final List<String> CHALLENGE_HEADERS = List.of(
            "cf-mitigated", // Cloudflare: "challenge"
            "x-amzn-waf-action", // AWS WAF: "challenge" / "captcha"
            "x-sucuri-block"); // Sucuri firewall block

    /**
     * Server banners of CDN edges that answer 403 for bot/IP-reputation blocks. Scans leave through
     * a shared VPN exit, which these block intermittently, so a 403 from one says more about the
     * exit address than the site. An origin's own 403 behind the same CDN is indistinguishable;
     * keeping its previous state is the lesser error (it was last seen on a real response).
     */
    private static final List<String> BLOCKING_EDGE_SERVERS = List.of("cloudflare", "akamaighost", "sucuri");

    /**
     * @param status the status of the host's own last response (the chain stops at the first
     *     off-host redirect, so this is never another host's)
     * @param firstHeader first value of a (lowercase) response header on that response, or null
     * @param offHostRedirect whether that response was a redirect to another host, left unrequested
     */
    public static Grade classify(int status, Function<String, String> firstHeader, boolean offHostRedirect) {
        for (String header : CHALLENGE_HEADERS) {
            if (firstHeader.apply(header) != null) {
                return new Grade(Kind.NOT_GRADEABLE, "waf-challenge");
            }
        }
        if (status >= 500) {
            return new Grade(Kind.NOT_GRADEABLE, "server-error");
        }
        if (status == 429) {
            return new Grade(Kind.NOT_GRADEABLE, "rate-limited");
        }
        if (status == 403 && isBlockingEdge(firstHeader.apply("server"))) {
            return new Grade(Kind.NOT_GRADEABLE, "edge-blocked");
        }
        if (status >= 300 && status < 400) {
            return new Grade(Kind.NO_DOCUMENT, offHostRedirect ? "off-host-redirect" : "redirect");
        }
        if (status >= 400) {
            return new Grade(Kind.NO_DOCUMENT, "client-error");
        }
        if (status == 204 || status == 205) {
            return new Grade(Kind.NO_DOCUMENT, "no-content");
        }
        if (status >= 200) {
            return isHtml(firstHeader.apply("content-type"))
                    ? new Grade(Kind.HTML_DOCUMENT, "html")
                    : new Grade(Kind.NON_HTML, "non-html");
        }
        return new Grade(Kind.NOT_GRADEABLE, "unexpected-status");
    }

    /** Absent Content-Type counts as HTML: a browser sniffs it and may render it, and the body is not read here to tell. */
    public static boolean isHtml(String contentType) {
        if (contentType == null || contentType.isBlank()) {
            return true;
        }
        int semi = contentType.indexOf(';');
        String mediaType = (semi >= 0 ? contentType.substring(0, semi) : contentType).trim().toLowerCase(Locale.ROOT);
        return mediaType.equals("text/html") || mediaType.equals("application/xhtml+xml");
    }

    private static boolean isBlockingEdge(String server) {
        if (server == null) {
            return false;
        }
        String lower = server.trim().toLowerCase(Locale.ROOT);
        return BLOCKING_EDGE_SERVERS.stream().anyMatch(lower::startsWith);
    }
}
