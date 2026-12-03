package org.freedonia.bloodhound.worker.modules.fingerprint;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.freedonia.bloodhound.worker.modules.common.OwnResponse;

/**
 * What one hostname itself served, ready for signature matching: headers keyed lowercase, body
 * capped. Everything in here came from the scanned host - see {@link #fromOwnChain}.
 *
 * @param headers first value of every header across the host's own responses (later hops win)
 * @param setCookieHeaders every Set-Cookie the host sent, on any of its own responses
 * @param body the host's own final document, or null when it served none (it only redirected)
 * @param grade what kind of answer the host's last response was - NOT_GRADEABLE means this run
 *     says nothing reliable about the host, and its previously stored fingerprint is kept
 * @param finalUrl the URL of the host's last response (relative links in {@code body} resolve
 *     against it), or null
 * @param redirectsTo where the host's last response redirected when that was another host - left
 *     unrequested and recorded only as metadata - or null
 */
public record TechFetchResult(
        Map<String, String> headers,
        List<String> setCookieHeaders,
        String body,
        OwnResponse.Grade grade,
        String finalUrl,
        String redirectsTo) {

    /** A plain served page - the shape most signature tests need. */
    public TechFetchResult(Map<String, String> headers, List<String> setCookieHeaders, String body) {
        this(headers, setCookieHeaders, body, new OwnResponse.Grade(OwnResponse.Kind.HTML_DOCUMENT, "html"), null, null);
    }

    /** One response along the host's own redirect chain. */
    public record Hop(String url, int status, Map<String, List<String>> headers) {}

    public boolean evaluated() {
        return grade.kind() != OwnResponse.Kind.NOT_GRADEABLE;
    }

    /**
     * Builds the result from the host's own chain only. TechFetcher follows redirects only while
     * they stay on the scanned hostname (OwnResponse#sameHost), so every hop here is the host's own
     * response, and {@code unfollowedRedirect} is the first off-host Location, never requested.
     *
     * <p>Why: the fetch used to follow up to five redirects anywhere and fingerprint the final page,
     * every hop's headers and the final Set-Cookie under the scanned hostname. Those fingerprints
     * drive TECH_KNOWN_CVE / TECH_KNOWN_EXPLOITED_VULNERABILITY / TECH_EOL_* centrally, so one
     * outdated library on a redirect destination (www, a marketing site, a third-party SaaS or
     * identity provider that is not the customer's at all) became a CVE/KEV finding on every host
     * that redirected there.
     *
     * <p>Headers and cookies are read from every hop: a Server or X-Powered-By header, a session
     * cookie or WordPress's {@code X-Redirect-By} on the host's own redirect response IS the host's
     * stack. The body is read only from a final response that is not itself a redirect - a
     * redirect's stub body is not a document the host serves.
     *
     * @param lastBody the capped body of the last hop (may be null)
     */
    public static TechFetchResult fromOwnChain(List<Hop> hops, String lastBody, String unfollowedRedirect) {
        if (hops.isEmpty()) {
            throw new IllegalArgumentException("a fetched chain has at least one response");
        }
        Map<String, String> headers = new LinkedHashMap<>();
        List<String> cookies = new ArrayList<>();
        for (Hop hop : hops) {
            hop.headers().forEach((name, values) -> {
                if (name == null || values == null || values.isEmpty()) {
                    return;
                }
                String lower = name.toLowerCase(Locale.ROOT);
                headers.put(lower, values.get(0));
                if (lower.equals("set-cookie")) {
                    cookies.addAll(values);
                }
            });
        }
        Hop last = hops.get(hops.size() - 1);
        OwnResponse.Grade grade = OwnResponse.classify(
                last.status(), name -> firstValue(last.headers(), name), unfollowedRedirect != null);
        boolean redirect = last.status() >= 300 && last.status() < 400;
        return new TechFetchResult(
                Map.copyOf(headers),
                List.copyOf(cookies),
                redirect ? null : lastBody,
                grade,
                last.url(),
                unfollowedRedirect);
    }

    private static String firstValue(Map<String, List<String>> headers, String lowerName) {
        for (Map.Entry<String, List<String>> e : headers.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(lowerName) && e.getValue() != null && !e.getValue().isEmpty()) {
                return e.getValue().get(0);
            }
        }
        return null;
    }
}
