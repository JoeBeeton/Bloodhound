package org.freedonia.bloodhound.worker.modules.typosquat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.freedonia.bloodhound.common.net.SafeAddressValidator;
import org.freedonia.bloodhound.common.net.SafeHttpGet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Calls the browserless/chromium sidecar (see docker-compose.yml) to render
 * a hostname's homepage and capture a small PNG screenshot, for
 * {@link ScreenshotSimilarity}-based visual-similarity comparison against the
 * real target.
 *
 * <p>The sidecar has full network access within the Docker network (it's a
 * real browser, not a scoped HTTP client) - unlike this codebase's other
 * fetchers, which make the outbound connection themselves and can reuse
 * {@link SafeAddressValidator}/{@code SafeHttpGet} directly, a URL handed to
 * the sidecar is resolved and fetched entirely on its side. Validating the
 * hostname here before ever sending it - same requirement, same check,
 * different reason: without it, the sidecar could be pointed at an internal
 * service by hostname (e.g. central-server's actuator endpoints) rather
 * than an external target.
 *
 * <p>That up-front check only covers the first URL. Chromium then follows HTTP redirects, meta
 * refreshes and script navigation wherever they lead, and loads iframes and subresources from
 * anywhere - and the resulting PNG is returned to the tenant. A security review found that a
 * page redirecting to an internal address would come back as a screenshot of that internal page.
 * Three application-level layers now sit on top of the start-host check, as defence in depth
 * behind the network isolation that is the actual fix (in production the screenshotter shares
 * the VPN namespace, which has no route to app_net and whose iptables rules stop uid 999 reaching
 * the job gateway and the other sidecars' loopback ports - see docker-compose.prod.yml and
 * gluetun/post-rules.txt):
 * <ol>
 *   <li><b>Fail closed on the hand-off.</b> {@link #capture} refuses a hostname that does not
 *       resolve ({@link SafeAddressValidator#requireResolvableAndSafe}) or whose last label is a
 *       number ({@link SafeAddressValidator#endsInANumber}), because Java and Chromium parse such
 *       strings differently: {@code 012.0.0.5} is the public 12.0.0.5 to Java and 10.0.0.5 to
 *       Chromium; {@code 0x7f.1} is an unresolvable name to Java and 127.0.0.1 to Chromium.
 *   <li><b>Block private destinations inside the browser.</b> {@link #REJECT_REQUEST_PATTERNS} is
 *       sent as browserless's {@code rejectRequestPattern}, which aborts any request - the
 *       navigation itself, every redirect hop, iframes, subresources - whose URL names a
 *       loopback/private/link-local/CGNAT IPv4 literal, any IPv6 literal, {@code localhost}, or a
 *       single-label name (the namespace's own {@code /etc/hosts} entries). Chromium canonicalises
 *       URLs before this match, so octal/hex/shorthand IPv4 spellings are caught in their
 *       dotted-decimal form (verified against the browserless image with redirects to
 *       {@code 0254.022.0.3}, {@code 0xac120003} and {@code [::ffff:172.18.0.3]}). It cannot see
 *       where a DNS name resolves, which is why it is only a supplement.
 *   <li><b>Check where the browser actually ended up.</b> browserless reports the main document's
 *       final URL and the IP it connected to in {@code X-Response-URL}/{@code X-Response-IP}
 *       (verified on the browserless/chromium image: after an HTTP redirect the headers name the
 *       redirect target and its real address). {@link #finalDestinationProblem} discards the
 *       image unless both are present, the URL is plain http(s) to a non-local host, and the IP is
 *       publicly routable - this catches a redirect to an internal service by DNS name, which
 *       layer 2 cannot. It does not cover iframes or subresources inside an otherwise public page.
 * </ol>
 *
 * <p>Best-effort like every other non-essential signal in this module
 * (WHOIS lookups, registration dates): a screenshot failure - target down,
 * sidecar error, timeout, an unsafe final destination - never fails the typosquat check itself,
 * it just means no visual-similarity score for that candidate.
 */
public class TyposquatScreenshotter {

    private static final Logger log = LoggerFactory.getLogger(TyposquatScreenshotter.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Small on purpose: this is a similarity signal + UI thumbnail, not a full-resolution archive. */
    private static final int VIEWPORT_WIDTH = 800;
    private static final int VIEWPORT_HEIGHT = 600;
    private static final Duration PAGE_LOAD_TIMEOUT = Duration.ofSeconds(8);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(15);

    /**
     * Connect + headers + the PNG body - see SafeHttpGet#send. {@link #REQUEST_TIMEOUT} covers
     * the part where browserless loads the page and renders (it only sends headers once the
     * screenshot exists); this adds a bound on then receiving it. The sidecar is trusted, but a
     * hung Chromium that stops part-way through a response is a realistic failure, and the read
     * of its body previously had no time limit.
     */
    private static final Duration TOTAL_DEADLINE = Duration.ofSeconds(30);

    /**
     * A security review found doCapture used BodyHandlers.ofByteArray(), buffering the entire
     * screenshot response into memory with no size limit - the same issue already fixed elsewhere
     * in the worker module via SafeHttpGet, just on the binary-response side (readCappedBytes)
     * instead of the text side (readCappedUtf8). Lower risk than the already-fixed cases - the
     * browserless sidecar is a trusted internal Docker service, not attacker-influenced - but it's
     * the one outbound HTTP call left in the module without the equivalent treatment, worth doing
     * purely for consistency. Generous relative to a real PNG at this fixed 800x600 viewport
     * (typically tens to low hundreds of KB): even an uncompressed raw bitmap at this resolution
     * (800*600*4 bytes ~= 1.9MB) is well under this cap.
     */
    private static final int MAX_SCREENSHOT_BYTES = 5_000_000;

    /**
     * browserless {@code rejectRequestPattern} entries - JavaScript regexes, matched by browserless
     * against each request's canonical URL (see layer 2 in the class doc). Each allows an optional
     * {@code user:pass@} before the host, since a top-level navigation may carry one. Package-
     * visible so the patterns are unit-tested; the constructs used ({@code (?:)}, {@code \d},
     * classes) mean the same in java.util.regex as in JavaScript.
     */
    private static final String END_OF_HOST = "(?::\\d+)?(?:[/?#]|$)";

    static final List<String> REJECT_REQUEST_PATTERNS = List.of(
            // Single-label hosts: localhost, ip6-localhost, the compose service names and the
            // container hostname that /etc/hosts maps inside the shared namespace.
            "^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?[^/?#@.:\\[]+\\.?(?::\\d+)?(?:[/?#]|$)",
            // *.localhost (Chromium resolves the whole subtree to loopback).
            "^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?[^/?#@\\[]*\\.localhost\\.?(?::\\d+)?(?:[/?#]|$)",
            // 0.0.0.0/8, 10/8, 127/8. IPv4 entries match the whole dotted-quad host (Chromium's
            // canonical form), so a name like 10.example.com is not caught by accident.
            "^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?(?:0|10|127)(?:\\.\\d{1,3}){3}" + END_OF_HOST,
            // 169.254/16 link-local, including cloud metadata.
            "^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?169\\.254(?:\\.\\d{1,3}){2}" + END_OF_HOST,
            "^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?192\\.168(?:\\.\\d{1,3}){2}" + END_OF_HOST,
            // 172.16/12 - every Docker bridge network on the host lives here.
            "^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?172\\.(?:1[6-9]|2\\d|3[01])(?:\\.\\d{1,3}){2}" + END_OF_HOST,
            // 100.64/10 CGNAT.
            "^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?100\\.(?:6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])(?:\\.\\d{1,3}){2}" + END_OF_HOST,
            // Every IPv6 literal (::1, ULA, link-local, IPv4-mapped/compatible forms...). Public
            // pages essentially never reference one, so a blanket block is simpler than a list.
            "^[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?\\[");

    private static final Pattern SCHEME_AND_AUTHORITY = Pattern.compile("^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)");

    /** Only characters that can appear in an IPv4 or IPv6 literal - guards InetAddress.getByName against doing a DNS lookup. */
    private static final Pattern IP_LITERAL_CHARS = Pattern.compile("[0-9A-Fa-f:.]+");

    /** Plain LDH hostname with at least two labels - no port, userinfo, path, or anything a URL parser could split differently. */
    private static final Pattern PLAIN_HOSTNAME = Pattern.compile(
            "^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$");

    // HTTP/1.1 explicitly - confirmed live that the sidecar's JSON body parser rejects a
    // perfectly valid JSON body ("Couldn't parse JSON body") when JDK HttpClient's default
    // HTTP/2-upgrade-attempt behavior is left in place against this particular Node.js/Express
    // server, a known class of interop issue between JDK HttpClient and servers that don't
    // fully support the h2c upgrade path cleanly.
    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .version(HttpClient.Version.HTTP_1_1)
            .build();
    private final String baseUrl;
    private final String apiKey;

    public TyposquatScreenshotter(String baseUrl, String apiKey) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.apiKey = apiKey;
    }

    /** Returns null on any failure (unsafe host, unreachable sidecar, page load timeout, non-200 response, unsafe final destination) - never throws. */
    public byte[] capture(String hostname) {
        if (!isPlainPublicStyleHostname(hostname)) {
            log.debug("refusing to screenshot {} - not a plain DNS hostname that Java and a browser parse the same way", hostname);
            return null;
        }
        try {
            SafeAddressValidator.requireResolvableAndSafe(hostname);
        } catch (Exception e) {
            log.debug("refusing to screenshot {} - {}", hostname, e.getMessage());
            return null;
        }
        try {
            return doCapture("https://" + hostname + "/");
        } catch (Exception httpsFailure) {
            try {
                return doCapture("http://" + hostname + "/");
            } catch (Exception httpFailure) {
                log.debug(
                        "screenshot capture failed for {} (https: {}, http: {})",
                        hostname,
                        httpsFailure.toString(),
                        httpFailure.toString());
                return null;
            }
        }
    }

    /**
     * The syntactic half of {@link #capture}'s hand-off check: a plain multi-label LDH hostname
     * whose last label is not a number and which is not {@code localhost} or under it. Typosquat
     * candidates are generated in punycode (see PermutationGenerator), and roots have already
     * passed central-server's HostnamePattern, so nothing legitimate is refused - but roots created
     * before HostnamePattern refused numeric final labels may still exist, hence checking here too.
     */
    static boolean isPlainPublicStyleHostname(String hostname) {
        if (hostname == null || !PLAIN_HOSTNAME.matcher(hostname).matches()) {
            return false;
        }
        if (SafeAddressValidator.endsInANumber(hostname)) {
            return false;
        }
        String lower = hostname.toLowerCase(Locale.ROOT);
        return !lower.equals("localhost") && !lower.endsWith(".localhost");
    }

    /** Package-visible so tests can drive it against a fake sidecar without the hostname/DNS checks in {@link #capture}. */
    byte[] doCapture(String pageUrl) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/screenshot?token=" + apiKey))
                .timeout(REQUEST_TIMEOUT)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(requestBody(pageUrl), StandardCharsets.UTF_8))
                .build();
        HttpResponse<InputStream> response = SafeHttpGet.send(client, request, HttpResponse.BodyHandlers.ofInputStream(), TOTAL_DEADLINE);
        if (response.statusCode() != 200) {
            response.body().close();
            log.debug(
                    "non-200 from screenshotter for {}: status={}",
                    pageUrl,
                    response.statusCode());
            return null;
        }
        String problem = finalDestinationProblem(
                response.headers().firstValue("X-Response-URL").orElse(null),
                response.headers().firstValue("X-Response-IP").orElse(null));
        if (problem != null) {
            response.body().close();
            // Info, not debug: either something tried to steer the browser somewhere internal, or
            // the sidecar stopped sending the headers this check depends on (an image change) and
            // every screenshot is now being discarded - both worth seeing in the worker log.
            log.info("discarding screenshot requested for {} - {}", pageUrl, problem);
            return null;
        }
        return SafeHttpGet.readCappedBytes(response.body(), MAX_SCREENSHOT_BYTES);
    }

    /** The browserless /screenshot request body. Built with Jackson rather than by string formatting, since the reject patterns are full of backslashes. */
    static String requestBody(String pageUrl) {
        ObjectNode body = MAPPER.createObjectNode();
        body.put("url", pageUrl);
        body.putObject("options").put("type", "png");
        body.putObject("viewport").put("width", VIEWPORT_WIDTH).put("height", VIEWPORT_HEIGHT);
        body.putObject("gotoOptions").put("timeout", PAGE_LOAD_TIMEOUT.toMillis());
        ArrayNode reject = body.putArray("rejectRequestPattern");
        REJECT_REQUEST_PATTERNS.forEach(reject::add);
        try {
            return MAPPER.writeValueAsString(body);
        } catch (Exception e) {
            throw new IllegalStateException("could not serialise screenshot request", e);
        }
    }

    /**
     * Null if the main document browserless rendered came from somewhere safe to show the tenant,
     * otherwise a short reason. Fails closed: missing or unparseable headers are a problem, since
     * "we don't know where the browser ended up" must not be treated as "it ended up somewhere
     * fine". Pure - the IP header is a literal and is never resolved.
     *
     * @param responseUrl browserless's {@code X-Response-URL}: the main document's final URL
     * @param responseIp browserless's {@code X-Response-IP}: the address Chromium actually
     *     connected to for it ({@code 1.2.3.4}, or bracketed IPv6 such as {@code [2001:db8::1]})
     */
    static String finalDestinationProblem(String responseUrl, String responseIp) {
        if (responseUrl == null || responseUrl.isBlank() || responseIp == null || responseIp.isBlank()) {
            return "the sidecar did not report the final URL and IP (X-Response-URL/X-Response-IP)";
        }
        // Only scheme and authority are needed, so they're taken apart directly rather than with
        // java.net.URI, which rejects characters Chromium legitimately leaves unescaped in a
        // canonical query string ({, }, |, ^) - that would discard harmless screenshots.
        Matcher m = SCHEME_AND_AUTHORITY.matcher(responseUrl.trim());
        if (!m.lookingAt()) {
            return "unparseable final URL";
        }
        String scheme = m.group(1).toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            return "final URL is not http(s): " + scheme;
        }
        String host = hostOf(m.group(2));
        if (host == null || host.isEmpty()) {
            return "final URL has no host";
        }
        host = host.toLowerCase(Locale.ROOT);
        boolean allowlisted = SafeAddressValidator.isHostnameAllowlisted(host);
        if (!allowlisted) {
            if (host.equals("localhost") || host.endsWith(".localhost") || !host.contains(".") && !host.contains(":")) {
                return "final host is local: " + host;
            }
            if (IP_LITERAL_CHARS.matcher(host).matches() && (host.contains(":") || SafeAddressValidator.endsInANumber(host))) {
                InetAddress literal = parseLiteral(host);
                if (literal == null || SafeAddressValidator.isUnsafeToConnect(literal)) {
                    return "final host is a private/loopback/reserved address: " + host;
                }
            }
        }
        InetAddress connected = parseLiteral(stripBrackets(responseIp.trim()));
        if (connected == null) {
            return "unparseable final IP: " + responseIp;
        }
        if (!allowlisted && SafeAddressValidator.isUnsafeToConnect(connected)) {
            return "browser connected to a private/loopback/reserved address: " + connected.getHostAddress();
        }
        return null;
    }

    /** The host part of a URL authority ({@code [user[:pass]@]host[:port]}), brackets removed from an IPv6 literal; null if malformed. */
    private static String hostOf(String authority) {
        String hostPort = authority.substring(authority.lastIndexOf('@') + 1);
        if (hostPort.startsWith("[")) {
            int close = hostPort.indexOf(']');
            return close < 0 ? null : hostPort.substring(1, close);
        }
        int colon = hostPort.indexOf(':');
        return colon < 0 ? hostPort : hostPort.substring(0, colon);
    }

    private static String stripBrackets(String value) {
        return value.startsWith("[") && value.endsWith("]") ? value.substring(1, value.length() - 1) : value;
    }

    /**
     * An IP literal as an InetAddress, or null. {@link InetAddress#ofLiteral} (JDK 22+) never
     * performs a DNS lookup - unlike {@code getByName}, which silently falls back to resolving any
     * string it can't parse as a literal (e.g. a five-part dotted value).
     */
    private static InetAddress parseLiteral(String literal) {
        if (literal.isEmpty() || !IP_LITERAL_CHARS.matcher(literal).matches()) {
            return null;
        }
        try {
            return InetAddress.ofLiteral(literal);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
