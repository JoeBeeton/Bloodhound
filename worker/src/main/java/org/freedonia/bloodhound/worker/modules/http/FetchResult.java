package org.freedonia.bloodhound.worker.modules.http;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Raw fetch output for one hostname.
 *
 * <p>{@code chain} is every response the main {@code GET /} received from the scanned host
 * itself, in order: the first request, then each redirect that stayed on the same hostname (see
 * {@link HttpHeaderFetcher}). It is never empty. {@code offHostRedirect} is the resolved Location of
 * the chain's last response when that response was a redirect to a different host - recorded, never
 * requested - and null otherwise. Which of these responses the header rules grade, and whether they
 * can be graded at all this run, is {@link ResponseGrading}'s decision, not the fetcher's.
 *
 * <p>{@code plainHttp} is what a single {@code http://host/} GET returned with no redirects
 * followed (status + raw Location), or null when port 80 didn't answer at all - the input to
 * HTTP_NO_HTTPS_REDIRECT. {@code cors} is the response to a GET carrying a fabricated {@code Origin}
 * header, or null if that probe itself failed - the input to CORS_CREDENTIALED_ORIGIN_REFLECTION.
 * {@code openRedirect} is the first common redirect-param name (if any) whose redirect chain landed
 * on the probe domain - null if none of the probed names did - the input to HTTP_OPEN_REDIRECT.
 */
public record FetchResult(
        boolean https,
        List<Response> chain,
        String offHostRedirect,
        PlainHttpProbe plainHttp,
        CorsProbe cors,
        TraceProbe trace,
        OpenRedirectProbe openRedirect) {

    public FetchResult {
        if (chain == null || chain.isEmpty()) {
            throw new IllegalArgumentException("a fetch result needs at least one response");
        }
        chain = List.copyOf(chain);
    }

    /**
     * A host that answered its first request with a 200 HTML page and these headers - first value
     * each, lowercase names, Set-Cookie lines separately. The shape every parser test was written
     * against before the redirect chain existed, kept as a convenience for them.
     */
    public FetchResult(
            boolean https,
            Map<String, String> headers,
            List<String> setCookieHeaders,
            PlainHttpProbe plainHttp,
            CorsProbe cors,
            TraceProbe trace,
            OpenRedirectProbe openRedirect) {
        this(https, List.of(Response.single(200, headers, setCookieHeaders)), null, plainHttp, cors, trace, openRedirect);
    }

    public FetchResult(
            boolean https, Map<String, String> headers, List<String> setCookieHeaders, PlainHttpProbe plainHttp,
            CorsProbe cors) {
        this(https, headers, setCookieHeaders, plainHttp, cors, null, null);
    }

    public FetchResult(boolean https, Map<String, String> headers, List<String> setCookieHeaders) {
        this(https, headers, setCookieHeaders, null, null, null, null);
    }

    /** The response the chain ended on: the host's own final answer to {@code GET /}. */
    public Response last() {
        return chain.get(chain.size() - 1);
    }

    /**
     * One response from the scanned host. {@code headers} keys are lowercase and every value of a
     * repeated header is kept, in order - two Content-Security-Policy headers are two policies a
     * browser enforces, and two Set-Cookie headers are two cookies.
     */
    public record Response(String url, int status, Map<String, List<String>> headers) {

        public Response {
            Map<String, List<String>> lowered = new LinkedHashMap<>();
            if (headers != null) {
                headers.forEach((name, values) -> {
                    if (name != null && values != null && !values.isEmpty()) {
                        lowered.computeIfAbsent(name.toLowerCase(Locale.ROOT), k -> new ArrayList<>()).addAll(values);
                    }
                });
            }
            lowered.replaceAll((name, values) -> List.copyOf(values));
            headers = Map.copyOf(lowered);
        }

        static Response single(int status, Map<String, String> firstValues, List<String> setCookieHeaders) {
            Map<String, List<String>> headers = new LinkedHashMap<>();
            firstValues.forEach((name, value) -> headers.put(name, List.of(value)));
            if (!setCookieHeaders.isEmpty()) {
                headers.put("set-cookie", setCookieHeaders);
            }
            return new Response(null, status, headers);
        }

        /** Every value of this header, empty when absent. */
        public List<String> all(String name) {
            return headers.getOrDefault(name.toLowerCase(Locale.ROOT), List.of());
        }

        public String first(String name) {
            List<String> values = all(name);
            return values.isEmpty() ? null : values.get(0);
        }

        public boolean has(String name) {
            return !all(name).isEmpty();
        }
    }

    public record PlainHttpProbe(int status, String location) {}

    /** Raw Access-Control-Allow-* response headers to the fabricated-Origin probe - either may be null if absent. */
    public record CorsProbe(String allowOrigin, String allowCredentials) {}

    /** The response to a TRACE request - null if the probe itself failed (connection refused, etc., treated as "couldn't check", not a finding). echoedMarker says the response body contained this probe's own distinctive marker, i.e. the server really looped the request back. */
    public record TraceProbe(int statusCode, boolean echoedMarker) {}

    /**
     * paramName is which probed query-param name triggered the redirect (e.g. "redirect", "url").
     * location is the raw Location header value. requestUrl is the URL that returned it, which can
     * be a same-site hop after the original probe URL; the parser resolves location against it.
     */
    public record OpenRedirectProbe(String paramName, String location, String requestUrl) {}
}
