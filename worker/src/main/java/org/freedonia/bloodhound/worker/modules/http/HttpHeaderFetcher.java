package org.freedonia.bloodhound.worker.modules.http;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import org.freedonia.bloodhound.common.net.SafeAddressValidator;
import org.freedonia.bloodhound.common.net.SafeHttpGet;
import org.freedonia.bloodhound.common.net.ScanUserAgent;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.worker.modules.common.OwnResponse;

/**
 * Fetch side of the HTTP header check: a single plain GET, no different from
 * a normal browser request - exactly the kind of Tier 1 technique the
 * product's passive-scanning boundary is built around. Tries HTTPS first,
 * falls back to HTTP only to note the lack of TLS if HTTPS fails outright.
 * Redirects are followed manually via SafeHttpGet (SSRF guard: each hop's
 * resolved address is checked before it's requested) rather than the JDK's
 * built-in Redirect.NORMAL, which would happily follow a target's redirect
 * to an internal address with no validation at all - and, for the main fetch,
 * only while they stay on the scanned host (see {@link #get}).
 */
public class HttpHeaderFetcher {

    private static final int MAX_REDIRECTS = 5;

    /**
     * Connect + headers + body for any one request this class makes - see
     * {@link SafeHttpGet#send}. The 8-second request timeouts below only bound the wait for
     * headers; every probe here that uses {@code discarding()} still has to sit through the whole
     * body before it returns, and a host that never finishes sending one used to hold the probe
     * until HostFanOut's per-host timeout cancelled the task. Shorter than that per-host timeout
     * (30s, HttpHeaderModule) so one stalled probe fails on its own rather than taking the rest
     * of the host's checks with it.
     */
    private static final Duration TOTAL_DEADLINE = Duration.ofSeconds(20);

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    /**
     * A fabricated origin, not something any real site would legitimately allowlist - so seeing
     * it echoed back verbatim in Access-Control-Allow-Origin can only mean the server reflects
     * whatever Origin it's sent, not that this exact value happens to be on a real allowlist.
     * {@code .invalid} is the RFC 2606 TLD reserved for exactly this "definitely not a real,
     * resolvable domain" use.
     */
    static final String CORS_PROBE_ORIGIN = "https://bh-cors-probe.invalid";

    /** A distinctive marker header value - if a server's TRACE response echoes the request back (RFC 7231's own documented behavior for this method), this exact string reappearing in the response body confirms it's a genuine loop-back echo, not just any 200 response. */
    static final String TRACE_PROBE_MARKER = "bh-trace-probe-9f3a1c";

    /**
     * Common query-param names a login/logout/SSO flow redirects through after completing - not
     * exhaustive (an app-specific name could always exist), but these cover the overwhelming
     * majority of real-world open-redirect reports. Kept short deliberately: each is one extra GET
     * per hostname, and this module already fans out across up to 40 subdomains per target.
     */
    private static final List<String> OPEN_REDIRECT_PARAMS =
            List.of("redirect", "url", "next", "return", "continue");

    /**
     * Same RFC 2606 "definitely not a real, resolvable domain" reasoning as {@link #CORS_PROBE_ORIGIN}.
     * A finding needs a redirect whose resolved host is this domain (see OpenRedirectLocation), not
     * just this string somewhere in the Location header: same-site redirects routinely carry the
     * query string, probe value included.
     */
    static final String OPEN_REDIRECT_PROBE_MARKER = "bh-open-redirect-probe.invalid";

    static final String OPEN_REDIRECT_PROBE_TARGET = "https://" + OPEN_REDIRECT_PROBE_MARKER + "/";

    /** Requests per param chain: the probe itself plus up to two same-site hops (apex to www, then a locale prefix). */
    static final int OPEN_REDIRECT_MAX_HOPS = 3;

    /** Total time for all open-redirect chains on one host. */
    private static final Duration OPEN_REDIRECT_BUDGET = Duration.ofSeconds(12);

    /**
     * @param rootDomain the scan target's root domain. Open-redirect probing follows same-site
     *     hops under it (careers.example.com to www.example.com) and nowhere else. Null limits
     *     following to {@code hostname} and its subdomains.
     */
    public FetchResult fetch(String hostname, String rootDomain) throws ScanModuleException {
        FetchResult.PlainHttpProbe plainHttp = probePlainHttp(hostname);
        try {
            return toResult(true, hostname, rootDomain, get("https://" + hostname + "/", hostname), plainHttp);
        } catch (Exception httpsFailure) {
            try {
                return toResult(false, hostname, rootDomain, get("http://" + hostname + "/", hostname), plainHttp);
            } catch (Exception httpFailure) {
                throw new ScanModuleException("failed to reach " + hostname + " over HTTPS or HTTP", httpFailure);
            }
        }
    }

    /**
     * One extra GET against the same scheme+host that just answered, carrying a fabricated
     * {@code Origin} header - the question is specifically "does this server echo back whatever
     * Origin it's handed" (a credentialed cross-origin request forgery enabler), which reading
     * the main fetch's own (no Origin header sent) response can never answer. Best-effort: a
     * failure here just means no CORS evidence, not a whole-module failure - the main fetch
     * already succeeded, which is the part every other header check here depends on.
     */
    private FetchResult.CorsProbe probeCors(boolean https, String hostname) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create((https ? "https://" : "http://") + hostname + "/"))
                    .timeout(Duration.ofSeconds(8))
                    .header("User-Agent", ScanUserAgent.VALUE)
                    .header("Origin", CORS_PROBE_ORIGIN)
                    .GET()
                    .build();
            HttpResponse<Void> response =
                    SafeHttpGet.send(client, request, HttpResponse.BodyHandlers.discarding(), TOTAL_DEADLINE);
            return new FetchResult.CorsProbe(
                    response.headers().firstValue("access-control-allow-origin").orElse(null),
                    response.headers().firstValue("access-control-allow-credentials").orElse(null));
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * One GET to {@code http://host/} with NO redirect following - the question is precisely
     * "what does the first cleartext response do", which the redirect-following {@link #get}
     * can't answer (it either lands on the final page or throws). Null when nothing answers
     * on port 80: not serving cleartext at all is the ideal, not a finding. Connects to the
     * same hostname the HTTPS fetch validates, via the same SafeAddressValidator gate.
     */
    private FetchResult.PlainHttpProbe probePlainHttp(String hostname) {
        try {
            SafeAddressValidator.requireSafeIfResolvable(hostname);
            HttpRequest request = HttpRequest.newBuilder(URI.create("http://" + hostname + "/"))
                    .timeout(Duration.ofSeconds(8))
                    .header("User-Agent", ScanUserAgent.VALUE)
                    .GET()
                    .build();
            HttpResponse<Void> response =
                    SafeHttpGet.send(client, request, HttpResponse.BodyHandlers.discarding(), TOTAL_DEADLINE);
            return new FetchResult.PlainHttpProbe(
                    response.statusCode(), response.headers().firstValue("location").orElse(null));
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * One TRACE request against the same scheme+host that just answered - the question is
     * specifically "does this server process TRACE at all" (RFC 7231 2.1: a server SHOULD NOT
     * support it on an externally-facing endpoint, since it enables Cross-Site Tracing in
     * combination with other vulnerabilities), which reading the main GET's own response can
     * never answer. {@code BodyHandlers.ofString()} (not {@code discarding()}, unlike every other
     * probe in this class) specifically so {@code echoedMarker} can confirm the response is a
     * genuine echo-back, not just coincidentally a 200 - capped the same way SafeHttpGet's own
     * capped reads are, since this body is attacker-influenceable like any other target response.
     * Best-effort: a failure here just means no TRACE evidence, not a whole-module failure.
     */
    private FetchResult.TraceProbe probeTraceMethod(boolean https, String hostname) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create((https ? "https://" : "http://") + hostname + "/"))
                    .timeout(Duration.ofSeconds(8))
                    .header("User-Agent", ScanUserAgent.VALUE)
                    .header("X-Bh-Trace-Probe", TRACE_PROBE_MARKER)
                    .method("TRACE", HttpRequest.BodyPublishers.noBody())
                    .build();
            HttpResponse<java.io.InputStream> response =
                    SafeHttpGet.send(client, request, HttpResponse.BodyHandlers.ofInputStream(), TOTAL_DEADLINE);
            String body = SafeHttpGet.readCappedUtf8(response.body(), 10_000);
            return new FetchResult.TraceProbe(response.statusCode(), body.contains(TRACE_PROBE_MARKER));
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * One request chain per candidate param name (see {@link #OPEN_REDIRECT_PARAMS}). It stops at
     * the first redirect that lands on the probe domain. A redirect that stays on the target's own
     * site and keeps the probe value (apex to {@code www}, a locale prefix) is followed, up to
     * {@link #OPEN_REDIRECT_MAX_HOPS} requests, because the application that might honour the
     * param sits behind it. Anything else ends that param's chain and the next name is tried.
     * Stopping at the first 3xx of any kind used to end the probe on {@code redirect} for nearly
     * every apex, so the other names and the real application were never tested.
     *
     * <p>{@code Redirect.NEVER} on the shared client means each hop is read raw and every
     * followed hop is checked by SafeAddressValidator before it is requested. The whole probe has
     * a time budget so slow hosts can't push the module past HostFanOut's per-host timeout.
     * Best-effort: a failure just means the next param name is tried.
     */
    private FetchResult.OpenRedirectProbe probeOpenRedirect(boolean https, String hostname, String rootDomain) {
        String encodedTarget = URLEncoder.encode(OPEN_REDIRECT_PROBE_TARGET, StandardCharsets.UTF_8);
        long deadline = System.nanoTime() + OPEN_REDIRECT_BUDGET.toNanos();
        for (String param : OPEN_REDIRECT_PARAMS) {
            URI current = URI.create((https ? "https://" : "http://") + hostname + "/?" + param + "=" + encodedTarget);
            try {
                for (int hop = 0; hop < OPEN_REDIRECT_MAX_HOPS; hop++) {
                    long remaining = deadline - System.nanoTime();
                    if (remaining <= 0) {
                        return null;
                    }
                    SafeAddressValidator.requireSafeIfResolvable(current.getHost());
                    HttpRequest request = HttpRequest.newBuilder(current)
                            .timeout(Duration.ofNanos(Math.min(remaining, Duration.ofSeconds(8).toNanos())))
                            .header("User-Agent", ScanUserAgent.VALUE)
                            .GET()
                            .build();
                    // The remaining probe budget is the total deadline for this hop, body included:
                    // the per-request timeout above stops at headers, so without this a hop whose
                    // body never ends would overrun OPEN_REDIRECT_BUDGET by however long it liked.
                    HttpResponse<Void> response = SafeHttpGet.send(
                            client, request, HttpResponse.BodyHandlers.discarding(), Duration.ofNanos(remaining));
                    String location = response.headers().firstValue("location").orElse(null);
                    if (response.statusCode() < 300 || response.statusCode() >= 400 || location == null) {
                        break;
                    }
                    if (OpenRedirectLocation.pointsAtProbe(current, location)) {
                        return new FetchResult.OpenRedirectProbe(param, location, current.toString());
                    }
                    URI next = OpenRedirectLocation.resolve(current, location);
                    if (!OpenRedirectLocation.followable(next, rootDomain, hostname)) {
                        break;
                    }
                    current = next;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            } catch (Exception ignored) {
                // this param name's chain failed outright - try the next one
            }
        }
        return null;
    }

    /**
     * The main fetch follows redirects only while they stay on {@code hostname} (see
     * {@link OwnResponse#sameHost}) and records every response it gets; the first redirect to another host
     * ends it unrequested. It used to follow up to five redirects anywhere and hand the parser only
     * the final page, so a host that 301s to {@code www} or to a third-party login page was graded,
     * cookies included, as that page. Which recorded response is graded is ResponseGrading's call.
     */
    private SafeHttpGet.HopChain<Void> get(String url, String hostname) throws IOException, InterruptedException {
        return SafeHttpGet.getFollowingOnly(
                client,
                url,
                Duration.ofSeconds(8),
                TOTAL_DEADLINE,
                ScanUserAgent.VALUE,
                HttpResponse.BodyHandlers.discarding(),
                MAX_REDIRECTS,
                next -> OwnResponse.sameHost(next, hostname));
    }

    private FetchResult toResult(
            boolean https,
            String hostname,
            String rootDomain,
            SafeHttpGet.HopChain<Void> mainFetch,
            FetchResult.PlainHttpProbe plainHttp) {
        List<FetchResult.Response> chain = mainFetch.hops().stream()
                .map(hop -> new FetchResult.Response(hop.uri().toString(), hop.status(), hop.headers().map()))
                .toList();
        String offHostRedirect = mainFetch.unfollowedRedirect() == null ? null : mainFetch.unfollowedRedirect().toString();
        FetchResult.CorsProbe cors = probeCors(https, hostname);
        FetchResult.TraceProbe trace = probeTraceMethod(https, hostname);
        FetchResult.OpenRedirectProbe openRedirect = probeOpenRedirect(https, hostname, rootDomain);
        return new FetchResult(https, chain, offHostRedirect, plainHttp, cors, trace, openRedirect);
    }
}
