package org.freedonia.bloodhound.common.net;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLSession;

/**
 * GET with manually-followed, SSRF-guarded redirects: every hop's host is
 * resolved and checked against {@link SafeAddressValidator} before the
 * request for it is sent. Without this, a scanned target - which is by
 * definition attacker-influenceable, since it's whatever hostname a user
 * (or a compromised/malicious "competitor" domain someone is tracking) has
 * pointed this at - could 30x-redirect a fetch toward 169.254.169.254 or an
 * internal Docker-network address, and the response would flow straight into
 * findings/evidence data as if it came from the target itself. The client
 * passed in must have {@code Redirect.NEVER} configured; redirect handling
 * happens entirely here, one validated hop at a time.
 *
 * <p>Also home to {@link #send}, the total-deadline transport every outbound HTTP exchange in the
 * worker goes through (the redirect-following entry points here included) - see its javadoc for
 * why {@code HttpRequest.timeout} alone is not a deadline.
 *
 * <p>This closes the practical exploit path (a target's DNS answering with a
 * safe address at redirect time) but is not a full DNS-rebinding defense:
 * the validation lookup here and the connection {@link HttpClient#send} does
 * internally are two separate resolutions a few milliseconds apart, so a
 * TTL=0 attacker DNS server could in principle answer differently between
 * them. Fully closing that would mean pinning the exact validated IP for the
 * actual connection (not supported by the JDK's HttpClient without a custom
 * connector) - flagged as a known residual gap, not silently claimed as solved.
 */
public final class SafeHttpGet {

    private SafeHttpGet() {}

    /**
     * Sends one request under a single TOTAL deadline covering connect, TLS, request, response
     * headers AND the response body - the one place every outbound HTTP exchange in the worker
     * goes through, so "a scanned host cannot hold a thread for longer than N seconds" is enforced
     * here rather than re-derived (or forgotten) at each call site.
     *
     * <p>Why this exists: {@link HttpRequest.Builder#timeout} only bounds the wait for response
     * HEADERS. A security review measured (JDK 25.0.5, 2-second timeout) that a server which sends
     * headers promptly and then trickles or stalls the body keeps {@code ofInputStream()} +
     * {@code readNBytes}, {@code ofString()} and {@code discarding()} blocked for as long as it
     * likes - a size cap ({@link #readCappedUtf8}) bounds memory, not time. One static file on any
     * tracked domain (competitor/watchlist domains included, which nobody had to authorize) was
     * enough to take a worker out of service until someone restarted the container.
     *
     * <p>How the deadline is enforced, per body-handling mode (each one verified against a
     * trickling loopback server in {@code SafeHttpGetDeadlineTest}, including that the server
     * sees the connection drop, i.e. the exchange is really aborted and not just abandoned):
     * <ul>
     *   <li>Handlers that only complete once the whole body has arrived ({@code ofString()},
     *       {@code discarding()}, {@code ofByteArray()}): the exchange runs via
     *       {@link HttpClient#sendAsync} and is awaited for at most the deadline; on expiry the
     *       returned future is cancelled, which makes the JDK client abort the exchange and close
     *       the connection.
     *   <li>{@code ofInputStream()}, whose future completes at headers and leaves the body to be
     *       read by the caller afterwards: the returned response's body is wrapped in a stream
     *       that a shared watchdog thread closes when the same deadline passes. Closing the JDK's
     *       response stream cancels the underlying subscription (dropping the connection) and
     *       makes a read blocked on it throw; the wrapper turns that into an
     *       {@link HttpTimeoutException} so a deadline is never mistaken for a short, complete
     *       body. Callers keep reading it with {@link #readCappedUtf8}/{@link #readCappedBytes}
     *       exactly as before - the size cap and the time cap are independent.
     * </ul>
     *
     * <p>Any per-request {@link HttpRequest.Builder#timeout} already on {@code request} is left
     * alone and still applies to the headers phase; {@code totalDeadline} is the outer bound. An
     * interrupt of the calling thread also aborts the exchange (and is rethrown), which is what
     * lets {@code HostFanOut}'s per-host cancel and the worker's per-job deadline stop a fetch.
     *
     * <p>No SSRF check happens here - this is the transport primitive. Callers fetching a
     * target-influenced URL either go through {@link #get}, which validates every hop, or run
     * their own {@link SafeAddressValidator} check first, exactly as they did before this method
     * existed.
     *
     * @throws HttpTimeoutException if the deadline passes before the response (headers, and for
     *     non-streaming handlers the body) is complete
     */
    public static <T> HttpResponse<T> send(
            HttpClient client, HttpRequest request, HttpResponse.BodyHandler<T> bodyHandler, Duration totalDeadline)
            throws IOException, InterruptedException {
        return sendBy(client, request, bodyHandler, System.nanoTime() + totalDeadline.toNanos(), totalDeadline);
    }

    /**
     * {@link #send} against an absolute {@link System#nanoTime()} deadline, so a multi-request
     * operation (a redirect chain) can hold every hop and the final body to ONE budget instead of
     * granting each hop a fresh one.
     */
    private static <T> HttpResponse<T> sendBy(
            HttpClient client,
            HttpRequest request,
            HttpResponse.BodyHandler<T> bodyHandler,
            long deadlineNanos,
            Duration totalDeadline)
            throws IOException, InterruptedException {
        long remainingNanos = deadlineNanos - System.nanoTime();
        if (remainingNanos <= 0) {
            throw deadlineExceeded(request.uri(), totalDeadline, null);
        }
        CompletableFuture<HttpResponse<T>> exchange = client.sendAsync(request, bodyHandler);
        HttpResponse<T> response;
        try {
            response = exchange.get(remainingNanos, TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            // Cancelling the future sendAsync returned is what aborts the exchange and releases
            // the connection (verified, see SafeHttpGetDeadlineTest) - merely abandoning it would
            // leave the HttpClient's selector thread reading the tarpit's body indefinitely.
            exchange.cancel(true);
            throw deadlineExceeded(request.uri(), totalDeadline, null);
        } catch (InterruptedException e) {
            exchange.cancel(true);
            throw e;
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            // Rethrown as the type the synchronous send() would have thrown (ConnectException,
            // HttpTimeoutException for the headers timeout, SSLException, ...) so every existing
            // catch block at the call sites keeps meaning what it meant.
            if (cause instanceof IOException io) {
                throw io;
            }
            if (cause instanceof RuntimeException runtime) {
                throw runtime;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IOException(cause);
        }
        if (response.body() instanceof InputStream stream) {
            DeadlineInputStream bounded = new DeadlineInputStream(stream, request.uri(), totalDeadline, deadlineNanos);
            @SuppressWarnings("unchecked")
            T body = (T) bounded;
            return new BodyReplacedResponse<>(response, body);
        }
        return response;
    }

    private static HttpTimeoutException deadlineExceeded(URI uri, Duration totalDeadline, Throwable cause) {
        HttpTimeoutException timeout = new HttpTimeoutException("no complete response from " + uri.getHost()
                + " within the " + totalDeadline.toMillis() + "ms total deadline (connect + headers + body)");
        if (cause != null) {
            timeout.initCause(cause);
        }
        return timeout;
    }

    /**
     * One daemon thread for every in-flight streamed body in the JVM: all it ever does is close a
     * stream at its deadline (a non-blocking subscription cancel inside the JDK client), so it
     * cannot itself be held up by a slow host. Daemon so it never keeps a worker JVM alive;
     * remove-on-cancel so the normal case (body read and closed long before its deadline) doesn't
     * accumulate dead entries in the queue for the length of the deadline.
     */
    private static final ScheduledThreadPoolExecutor BODY_DEADLINE_WATCHDOG = newWatchdog();

    private static ScheduledThreadPoolExecutor newWatchdog() {
        ScheduledThreadPoolExecutor watchdog = new ScheduledThreadPoolExecutor(1, runnable -> {
            Thread thread = new Thread(runnable, "http-body-deadline-watchdog");
            thread.setDaemon(true);
            return thread;
        });
        watchdog.setRemoveOnCancelPolicy(true);
        return watchdog;
    }

    /**
     * The body of a streamed response, bounded by the exchange's total deadline - see
     * {@link #send}. Reads that complete before the deadline behave exactly like the stream
     * underneath. Once the deadline passes the underlying stream is closed from the watchdog
     * thread (unblocking any read parked on it) and every read from then on throws
     * {@link HttpTimeoutException}, including a read that would otherwise have reported a clean
     * end-of-stream: a body cut off by the deadline must never look like a complete one.
     */
    private static final class DeadlineInputStream extends FilterInputStream {

        private final URI uri;
        private final Duration totalDeadline;
        private final ScheduledFuture<?> expiry;
        private volatile boolean expired;

        DeadlineInputStream(InputStream in, URI uri, Duration totalDeadline, long deadlineNanos) {
            super(in);
            this.uri = uri;
            this.totalDeadline = totalDeadline;
            this.expiry = BODY_DEADLINE_WATCHDOG.schedule(
                    this::expire, Math.max(0, deadlineNanos - System.nanoTime()), TimeUnit.NANOSECONDS);
        }

        private void expire() {
            expired = true;
            try {
                in.close();
            } catch (IOException ignored) {
                // the point was to unblock the reader and drop the connection; nothing to report
            }
        }

        @Override
        public int read() throws IOException {
            try {
                int value = in.read();
                failIfExpired(null);
                return value;
            } catch (HttpTimeoutException e) {
                throw e;
            } catch (IOException e) {
                failIfExpired(e);
                throw e;
            }
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            try {
                int count = in.read(buffer, offset, length);
                failIfExpired(null);
                return count;
            } catch (HttpTimeoutException e) {
                throw e;
            } catch (IOException e) {
                failIfExpired(e);
                throw e;
            }
        }

        private void failIfExpired(IOException cause) throws HttpTimeoutException {
            if (expired) {
                throw deadlineExceeded(uri, totalDeadline, cause);
            }
        }

        @Override
        public void close() throws IOException {
            expiry.cancel(false);
            in.close();
        }
    }

    /** {@code delegate} with its body swapped for the deadline-bound stream - everything else passes straight through. */
    private record BodyReplacedResponse<T>(HttpResponse<T> delegate, T replacedBody) implements HttpResponse<T> {
        @Override
        public int statusCode() {
            return delegate.statusCode();
        }

        @Override
        public Optional<String> connectionLabel() {
            return delegate.connectionLabel();
        }

        @Override
        public HttpRequest request() {
            return delegate.request();
        }

        @Override
        public Optional<HttpResponse<T>> previousResponse() {
            return delegate.previousResponse();
        }

        @Override
        public HttpHeaders headers() {
            return delegate.headers();
        }

        @Override
        public T body() {
            return replacedBody;
        }

        @Override
        public Optional<SSLSession> sslSession() {
            return delegate.sslSession();
        }

        @Override
        public URI uri() {
            return delegate.uri();
        }

        @Override
        public HttpClient.Version version() {
            return delegate.version();
        }
    }

    /**
     * @param requestTimeout per-hop wait for response headers ({@link HttpRequest.Builder#timeout}),
     *     unchanged from before
     * @param totalDeadline the budget for the WHOLE call: every redirect hop's connect and headers
     *     plus the final response's body, see {@link #send}. Deliberately a required argument with
     *     no defaulted overload - a fetch of target-controlled content with no total deadline is
     *     the bug this parameter exists to make impossible to write.
     */
    public static <T> HttpResponse<T> get(
            HttpClient client,
            String url,
            Duration requestTimeout,
            Duration totalDeadline,
            String userAgent,
            HttpResponse.BodyHandler<T> bodyHandler,
            int maxRedirects)
            throws IOException, InterruptedException {
        return followRedirects(
                        client, url, requestTimeout, totalDeadline, userAgent, bodyHandler, maxRedirects,
                        SafeHttpGet::requireSafeHost)
                .response();
    }

    /**
     * A response together with the union of every hop's headers along the
     * way, not just the final destination's - lowercased, later hops
     * overwriting earlier ones on key conflict. {@link #get} discards
     * intermediate-hop headers entirely, which is right for its callers
     * (they want the final page), but a redirect response can itself carry
     * a genuine fingerprinting signal a scanner cares about - confirmed for
     * real against a live target: WordPress's canonical-URL redirect sets
     * {@code X-Redirect-By: WordPress} on the 301 itself, a strong signal
     * that never appears anywhere in the final destination page's own
     * headers or body.
     */
    public record RedirectChainResult<T>(HttpResponse<T> response, Map<String, String> allHopHeaders) {}

    /** Same {@code requestTimeout}/{@code totalDeadline} contract as {@link #get}. */
    public static <T> RedirectChainResult<T> getWithRedirectChainHeaders(
            HttpClient client,
            String url,
            Duration requestTimeout,
            Duration totalDeadline,
            String userAgent,
            HttpResponse.BodyHandler<T> bodyHandler,
            int maxRedirects)
            throws IOException, InterruptedException {
        return followRedirects(
                client, url, requestTimeout, totalDeadline, userAgent, bodyHandler, maxRedirects,
                SafeHttpGet::requireSafeHost);
    }

    /** One response along a redirect chain: the URL that was requested, its status, and its headers exactly as received (every value of a repeated header kept). */
    public record Hop(URI uri, int status, HttpHeaders headers) {}

    /**
     * What {@link #getFollowingOnly} saw. {@code hops} is every response actually received, in
     * order; {@code lastResponse} is the last of them (with its body). {@code unfollowedRedirect} is
     * the resolved Location of that last response when it was a redirect the caller's policy
     * declined to follow - never requested, so no SSRF check was needed or made for it - and null
     * otherwise. {@code redirectLimitReached} says the chain was still redirecting (to a URL the
     * policy would have followed) when the hop budget ran out.
     */
    public record HopChain<T>(
            HttpResponse<T> lastResponse, List<Hop> hops, URI unfollowedRedirect, boolean redirectLimitReached) {}

    /**
     * A redirect-following GET that follows only the redirects {@code follow} accepts and hands back
     * the whole chain instead of just the final page. Built for checks whose answer depends on WHICH
     * response is graded: HTTP_HEADERS must judge the scanned host's own response, and used to
     * grade whatever page {@link #get} landed on, often a different host (apex to www, a
     * third-party login page) whose headers and cookies were then reported as the scanned host's.
     *
     * <p>Unlike {@link #get}: a redirect the policy declines, a redirect with an unparseable
     * Location and an exhausted hop budget all end the chain and return it rather than throwing -
     * for this caller each is a description of the host, not a failed fetch. Every hop that IS
     * requested gets the same per-hop SSRF check and the same single total deadline as {@link #get}.
     *
     * @param follow decides, per resolved redirect target, whether to request it
     */
    public static <T> HopChain<T> getFollowingOnly(
            HttpClient client,
            String url,
            Duration requestTimeout,
            Duration totalDeadline,
            String userAgent,
            HttpResponse.BodyHandler<T> bodyHandler,
            int maxRedirects,
            Predicate<URI> follow)
            throws IOException, InterruptedException {
        return chase(client, url, requestTimeout, totalDeadline, userAgent, bodyHandler, maxRedirects,
                SafeHttpGet::requireSafeHost, follow, false);
    }

    /** {@link #getFollowingOnly} with an injectable host check, for loopback tests (see {@link HostCheck}). */
    static <T> HopChain<T> getFollowingOnly(
            HttpClient client,
            String url,
            Duration requestTimeout,
            Duration totalDeadline,
            String userAgent,
            HttpResponse.BodyHandler<T> bodyHandler,
            int maxRedirects,
            Predicate<URI> follow,
            HostCheck hostCheck)
            throws IOException, InterruptedException {
        return chase(client, url, requestTimeout, totalDeadline, userAgent, bodyHandler, maxRedirects,
                hostCheck, follow, false);
    }

    /** The per-hop host check - {@link #requireSafeHost} in production. A parameter only so the deadline tests can drive the real redirect loop against a loopback server, which the real check (correctly) refuses. */
    @FunctionalInterface
    interface HostCheck {
        void require(String host) throws IOException;
    }

    /**
     * The one redirect loop behind {@link #get} and {@link #getWithRedirectChainHeaders} (they
     * used to be two copies of it). All hops share one deadline. A redirect hop's own body is
     * closed before the next hop is requested when it is a stream: it was previously just
     * dropped, leaving that connection held open until the remote end gave up on it.
     */
    static <T> RedirectChainResult<T> followRedirects(
            HttpClient client,
            String url,
            Duration requestTimeout,
            Duration totalDeadline,
            String userAgent,
            HttpResponse.BodyHandler<T> bodyHandler,
            int maxRedirects,
            HostCheck hostCheck)
            throws IOException, InterruptedException {
        HopChain<T> chain = chase(
                client, url, requestTimeout, totalDeadline, userAgent, bodyHandler, maxRedirects, hostCheck,
                next -> true, true);
        Map<String, String> allHopHeaders = new LinkedHashMap<>();
        for (Hop hop : chain.hops()) {
            hop.headers().map().forEach((name, values) -> {
                if (!values.isEmpty()) {
                    allHopHeaders.put(name.toLowerCase(), values.get(0));
                }
            });
        }
        return new RedirectChainResult<>(chain.lastResponse(), allHopHeaders);
    }

    /**
     * The loop itself. {@code strict} is the {@link #get} contract (exhausting the hop budget throws
     * {@link TooManyRedirectsException}; a malformed Location propagates); non-strict is the
     * {@link #getFollowingOnly} contract (both end the chain and return it).
     */
    private static <T> HopChain<T> chase(
            HttpClient client,
            String url,
            Duration requestTimeout,
            Duration totalDeadline,
            String userAgent,
            HttpResponse.BodyHandler<T> bodyHandler,
            int maxRedirects,
            HostCheck hostCheck,
            Predicate<URI> follow,
            boolean strict)
            throws IOException, InterruptedException {
        long deadlineNanos = System.nanoTime() + totalDeadline.toNanos();
        List<Hop> hops = new ArrayList<>();
        String currentUrl = url;
        HttpResponse<T> response = null;
        for (int hop = 0; hop <= maxRedirects; hop++) {
            URI uri = URI.create(currentUrl);
            hostCheck.require(uri.getHost());
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(requestTimeout)
                    .header("User-Agent", userAgent)
                    .GET()
                    .build();
            response = sendBy(client, request, bodyHandler, deadlineNanos, totalDeadline);
            hops.add(new Hop(uri, response.statusCode(), response.headers()));
            int status = response.statusCode();
            if (status < 300 || status >= 400) {
                return new HopChain<>(response, List.copyOf(hops), null, false);
            }
            Optional<String> location = response.headers().firstValue("location");
            if (location.isEmpty()) {
                return new HopChain<>(response, List.copyOf(hops), null, false);
            }
            URI next;
            try {
                next = uri.resolve(location.get());
            } catch (IllegalArgumentException e) {
                if (strict) {
                    if (response.body() instanceof InputStream redirectBody) {
                        redirectBody.close();
                    }
                    throw e;
                }
                return new HopChain<>(response, List.copyOf(hops), null, false);
            }
            if (!follow.test(next)) {
                return new HopChain<>(response, List.copyOf(hops), next, false);
            }
            if (hop == maxRedirects) {
                break;
            }
            if (response.body() instanceof InputStream redirectBody) {
                redirectBody.close();
            }
            currentUrl = next.toString();
        }
        if (strict) {
            if (response != null && response.body() instanceof InputStream redirectBody) {
                redirectBody.close();
            }
            throw new TooManyRedirectsException("exceeded " + maxRedirects + " redirects following " + url);
        }
        return new HopChain<>(response, List.copyOf(hops), null, true);
    }

    /**
     * The redirect budget ran out. Its own type, not a bare IOException, because for some callers
     * a redirect is an answer rather than a failure: MTA-STS (RFC 8461 3.3) fetches with a budget
     * of zero, and a policy URL that redirects means "no valid policy" - a real finding - where a
     * timeout means "could not tell". With a plain IOException the two were indistinguishable.
     */
    public static final class TooManyRedirectsException extends IOException {
        public TooManyRedirectsException(String message) {
            super(message);
        }
    }

    /**
     * Reads at most {@code maxBytes} from {@code body}, decoded as UTF-8, and closes the
     * stream - the capped-read counterpart to fetching with {@code BodyHandlers.ofInputStream()}
     * instead of {@code ofString()}. A security review flagged that {@code ofString()} buffers
     * the ENTIRE response into memory with no size limit before any caller-side truncation ever
     * runs (found live: {@code TechFetcher} truncated to a char cap, but only after {@code
     * ofString()} had already fully buffered the untruncated body) - a scanned target, attacker-
     * influenceable by definition (see this class's own javadoc), could stream gigabytes within
     * the request timeout and exhaust the shared worker JVM's heap, affecting every other org's
     * queued scans on that worker, with zero authorization required since Tier 1 scanning runs
     * against any tracked competitor/watchlist domain. {@link InputStream#readNBytes(int)}
     * itself is what bounds memory here: it never allocates more than {@code maxBytes}
     * regardless of how much more the server tries to send, and truncates silently rather than
     * throwing past the cap - a partial page is still useful for parsing (generator meta tags,
     * titles, etc. are typically near the top), unlike discarding everything.
     *
     * <p>This caps SIZE only. How long the read may take is bounded by the stream itself: a body
     * obtained through {@link #send}/{@link #get} carries that exchange's total deadline (see
     * {@link #send}); for anything else (a raw socket, a subprocess pipe) the caller must arrange
     * its own bound, e.g. {@link IoDeadline}.
     */
    public static String readCappedUtf8(InputStream body, int maxBytes) throws IOException {
        return new String(readCappedBytes(body, maxBytes), StandardCharsets.UTF_8);
    }

    /**
     * The binary counterpart to {@link #readCappedUtf8} - same bounded-memory reasoning
     * ({@link InputStream#readNBytes(int)} never allocates more than {@code maxBytes} regardless
     * of how much more the server tries to send, silently truncating rather than throwing), just
     * without the UTF-8 decode step for callers whose response is binary (a screenshot PNG, an
     * image), not text.
     */
    public static byte[] readCappedBytes(InputStream body, int maxBytes) throws IOException {
        try (InputStream in = body) {
            return in.readNBytes(maxBytes);
        }
    }

    /**
     * Same allowlist gap independently found and fixed in {@code DualStackResolver}: this
     * method's own address-only {@link SafeAddressValidator#isUnsafeToConnect} loop never
     * consulted {@code BLOODHOUND_SSRF_ALLOWLIST} at all, so every module that fetches via
     * {@link #get} (HTTP_HEADERS included) failed against the allowlisted juiceshop.local
     * dev-fixture with "resolves to a private/loopback/reserved address" despite the env var
     * being set correctly - found live the same way: HTTP_HEADERS jobs against juiceshop.local
     * failing instantly while a raw curl from inside the same container succeeded fine.
     */
    private static void requireSafeHost(String host) throws IOException {
        if (SafeAddressValidator.isHostnameAllowlisted(host)) {
            return;
        }
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            throw new IOException("could not resolve " + host, e);
        }
        for (InetAddress address : addresses) {
            if (SafeAddressValidator.isUnsafeToConnect(address)) {
                throw new IOException(
                        "refusing to connect to " + host + " - resolves to a private/loopback/reserved address");
            }
        }
    }
}
