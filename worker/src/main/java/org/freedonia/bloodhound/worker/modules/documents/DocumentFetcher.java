package org.freedonia.bloodhound.worker.modules.documents;

import java.io.InputStream;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.OptionalLong;
import org.freedonia.bloodhound.common.net.SafeHttpGet;
import org.freedonia.bloodhound.common.net.ScanUserAgent;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.worker.modules.common.OwnResponse;
import org.freedonia.bloodhound.worker.ratelimit.HostnameRateLimiter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Fetch side of document-metadata discovery: one plain GET for the homepage
 * (to find document links - see {@link DocumentLinkDecisionLogic}), then one
 * bounded GET per discovered document. Genuinely passive - both are requests
 * any browser visiting the page would make.
 *
 * <p>Redirects: the homepage follows only same-host redirects ({@link OwnResponse#sameHost}),
 * like HttpHeaderFetcher and TechFetcher - it used to follow any redirect and harvest document
 * links from the destination page, so a host redirecting to another site had that site's
 * documents reported under this target. A host that only redirects elsewhere yields no links
 * (the destination is scanned itself when it is one of the target's hosts). A document download
 * follows only redirects that stay in document scope
 * ({@link DocumentLinkDecisionLogic#inScope(java.net.URI, String)}).
 */
public class DocumentFetcher {

    private static final Logger log = LoggerFactory.getLogger(DocumentFetcher.class);

    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);

    /**
     * Total time (redirects + headers + body, see SafeHttpGet#send - {@link #REQUEST_TIMEOUT}
     * stops at headers) for the homepage fetch, and separately for one document download. The
     * document figure is the larger because a real document can be up to
     * {@link #MAX_DOCUMENT_BYTES}; a download slower than that allows is skipped like any other
     * failed document (see {@link #fetchDocument}), not a failed scan.
     */
    private static final Duration HOMEPAGE_TOTAL_DEADLINE = Duration.ofSeconds(20);
    private static final Duration DOCUMENT_TOTAL_DEADLINE = Duration.ofSeconds(45);
    private static final int MAX_REDIRECTS = 5;
    private static final String USER_AGENT = ScanUserAgent.VALUE;

    /** A legitimate handbook/whitepaper-sized PDF is often several MB; this bounds worst-case memory/time without rejecting realistic documents. */
    static final long MAX_DOCUMENT_BYTES = 20L * 1024 * 1024;

    /** Homepage HTML only needs enough to find document links near the top of the page - nowhere near MAX_DOCUMENT_BYTES. */
    private static final int HOMEPAGE_BODY_CHAR_CAP = 300_000;

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    /**
     * The host's own homepage: {@code url} is where its same-host chain ended (relative links
     * resolve against it) and {@code html} is that response's capped body, or null when the host
     * served no page of its own - its chain ended on a redirect, to another host or otherwise.
     */
    public record Homepage(String url, String html) {}

    public Homepage fetchHomepage(String hostname) throws ScanModuleException {
        HostnameRateLimiter.shared().acquire(hostname);
        try {
            return getHomepage("https://" + hostname + "/", hostname);
        } catch (Exception httpsFailure) {
            try {
                return getHomepage("http://" + hostname + "/", hostname);
            } catch (Exception httpFailure) {
                throw new ScanModuleException("failed to reach " + hostname + " over HTTPS or HTTP", httpFailure);
            }
        }
    }

    /**
     * Returns null (never throws) on any failure - a document 404ing,
     * timing out, or exceeding {@link #MAX_DOCUMENT_BYTES} just means one
     * fewer document gets checked, not a failed scan; the same
     * best-effort-enrichment contract as {@code TechFetcher#fetchWpJson}.
     */
    public byte[] fetchDocument(String documentUrl, String scannedHost) {
        HostnameRateLimiter.shared().acquire(java.net.URI.create(documentUrl).getHost());
        try {
            // In-scope redirects only (it used to follow any): a linked document that redirects to
            // another organisation's host is not downloaded and reported under the target's URL.
            SafeHttpGet.HopChain<InputStream> chain = SafeHttpGet.getFollowingOnly(
                    client, documentUrl, REQUEST_TIMEOUT, DOCUMENT_TOTAL_DEADLINE, USER_AGENT,
                    HttpResponse.BodyHandlers.ofInputStream(), MAX_REDIRECTS,
                    next -> DocumentLinkDecisionLogic.inScope(next, scannedHost));
            HttpResponse<InputStream> response = chain.lastResponse();
            if (response.statusCode() != 200) {
                response.body().close();
                return null;
            }
            OptionalLong declaredLength = response.headers().firstValueAsLong("content-length");
            if (declaredLength.isPresent() && declaredLength.getAsLong() > MAX_DOCUMENT_BYTES) {
                response.body().close();
                return null;
            }
            try (InputStream is = response.body()) {
                byte[] buf = is.readNBytes((int) MAX_DOCUMENT_BYTES + 1);
                if (buf.length > MAX_DOCUMENT_BYTES) {
                    return null; // exceeded the cap even without a (trustworthy) declared Content-Length
                }
                return buf;
            }
        } catch (Exception e) {
            log.debug("document fetch of {} failed: {}", documentUrl, e.getMessage());
            return null;
        }
    }

    // ofInputStream()+readCappedUtf8, not ofString(): a security review found ofString()
    // buffers the ENTIRE response into memory with no size limit - a scanned target
    // (attacker-influenceable by definition) could stream gigabytes within the request timeout
    // and exhaust the shared worker JVM's heap. fetchDocument above already avoids this for
    // binary downloads via readNBytes; this closes the same gap for the homepage HTML fetch.
    private Homepage getHomepage(String url, String hostname) throws Exception {
        SafeHttpGet.HopChain<InputStream> chain = SafeHttpGet.getFollowingOnly(
                client, url, REQUEST_TIMEOUT, HOMEPAGE_TOTAL_DEADLINE, USER_AGENT,
                HttpResponse.BodyHandlers.ofInputStream(), MAX_REDIRECTS,
                next -> OwnResponse.sameHost(next, hostname));
        HttpResponse<InputStream> last = chain.lastResponse();
        String finalUrl = chain.hops().get(chain.hops().size() - 1).uri().toString();
        if (last.statusCode() >= 300 && last.statusCode() < 400) {
            last.body().close();
            return new Homepage(finalUrl, null);
        }
        return new Homepage(finalUrl, SafeHttpGet.readCappedUtf8(last.body(), HOMEPAGE_BODY_CHAR_CAP));
    }
}
