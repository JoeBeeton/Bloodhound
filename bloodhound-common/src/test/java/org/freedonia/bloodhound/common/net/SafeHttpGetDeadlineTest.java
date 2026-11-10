package org.freedonia.bloodhound.common.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * The property this whole change exists for: no entry point of {@link SafeHttpGet} can be held
 * past its total deadline by a server that sends response headers promptly and then trickles or
 * stalls the body.
 *
 * <p>Runs against a real loopback server and the real JDK HttpClient rather than mocks, because
 * the question is about the client's actual behaviour - the security review that prompted this
 * measured on JDK 25.0.5 that {@code HttpRequest.timeout} does NOT bound body reads for any of
 * {@code ofInputStream()}, {@code ofString()} or {@code discarding()}, and
 * {@link #control_requestTimeoutAloneDoesNotBoundTheBody} keeps that measurement in the suite so
 * the reason for the helper stays demonstrable. Each test then checks two things for one
 * body-handling mode: the caller gets control back at the deadline, and the server observes the
 * connection being dropped - i.e. the exchange was aborted and its connection released, not
 * merely abandoned with a client thread still reading from the tarpit.
 *
 * <p>Deadlines here are a few hundred milliseconds and the "slow" server trickles every 100 ms,
 * so the suite takes seconds; the class-level timeout is what turns a regression (a read that
 * never returns) into a failure instead of a hung build.
 */
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class SafeHttpGetDeadlineTest {

    private static final Duration DEADLINE = Duration.ofMillis(600);
    /** How far past the deadline a call may return and still count as "at the deadline" - scheduling slack, generous for a loaded CI box. */
    private static final long SLACK_MS = 1500;

    private TarpitServer server;
    private HttpClient client;

    @BeforeEach
    void start() throws IOException {
        server = new TarpitServer();
        client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(2))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @AfterEach
    void stop() throws IOException {
        server.close();
    }

    private HttpRequest request(String path) {
        // The per-request timeout is deliberately SHORTER than the total deadline and is always
        // satisfied (headers arrive immediately) - the point is that it does not help.
        return HttpRequest.newBuilder(URI.create(server.url(path)))
                .timeout(Duration.ofMillis(300))
                .GET()
                .build();
    }

    private static long millisSince(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000;
    }

    @Test
    void control_requestTimeoutAloneDoesNotBoundTheBody() throws Exception {
        // Plain client.send with a 300ms request timeout against a body that trickles for ~2s
        // and then ends: it returns only when the server finishes, several times past the
        // "timeout". If a future JDK changes this, the test fails and SafeHttpGet#send's
        // javadoc should be revisited - but nothing in the fix depends on it staying true.
        server.trickleThenFinishAfter(Duration.ofSeconds(2));
        long start = System.nanoTime();

        HttpResponse<String> response = client.send(request("/trickle"), HttpResponse.BodyHandlers.ofString());

        assertEquals(200, response.statusCode());
        assertTrue(millisSince(start) >= 1500, "expected the plain send to sit through the whole trickled body");
    }

    @Test
    void streamedBody_cappedRead_isCutOffAtTheDeadline_andTheConnectionIsReleased() throws Exception {
        long start = System.nanoTime();
        HttpResponse<InputStream> response =
                SafeHttpGet.send(client, request("/trickle"), HttpResponse.BodyHandlers.ofInputStream(), DEADLINE);
        assertEquals(200, response.statusCode());
        assertTrue(millisSince(start) < DEADLINE.toMillis(), "headers arrive at once; send must not wait for the body");

        // The mode nearly every fetcher uses: stream + size-capped read. The cap (1 MB) is far
        // more than the server will ever send, so only the deadline can end this read.
        HttpTimeoutException e = assertThrows(
                HttpTimeoutException.class, () -> SafeHttpGet.readCappedUtf8(response.body(), 1_000_000));

        assertWithinDeadline(start);
        assertTrue(e.getMessage().contains("total deadline"), e.getMessage());
        server.assertClientDroppedConnection();
    }

    @Test
    void streamedBody_rawReadNBytesIntoBuffer_isCutOffAtTheDeadline() throws Exception {
        // ExposedPathFetcher's shape: readNBytes straight into a fixed buffer, no helper.
        long start = System.nanoTime();
        HttpResponse<InputStream> response =
                SafeHttpGet.send(client, request("/trickle"), HttpResponse.BodyHandlers.ofInputStream(), DEADLINE);

        byte[] buffer = new byte[65_536];
        assertThrows(HttpTimeoutException.class, () -> {
            try (InputStream body = response.body()) {
                body.readNBytes(buffer, 0, buffer.length);
            }
        });

        assertWithinDeadline(start);
        server.assertClientDroppedConnection();
    }

    @Test
    void streamedBody_neverRead_isStillClosedAtTheDeadline() throws Exception {
        // A caller that looks at the status and walks away without reading or closing the body
        // must not pin the connection: the watchdog closes it regardless.
        SafeHttpGet.send(client, request("/trickle"), HttpResponse.BodyHandlers.ofInputStream(), DEADLINE);

        server.assertClientDroppedConnection();
    }

    @Test
    void discardedBody_isCutOffAtTheDeadline_andTheConnectionIsReleased() {
        long start = System.nanoTime();

        assertThrows(
                HttpTimeoutException.class,
                () -> SafeHttpGet.send(client, request("/trickle"), HttpResponse.BodyHandlers.discarding(), DEADLINE));

        assertWithinDeadline(start);
        server.assertClientDroppedConnection();
    }

    @Test
    void stringBody_isCutOffAtTheDeadline_andTheConnectionIsReleased() {
        long start = System.nanoTime();

        assertThrows(
                HttpTimeoutException.class,
                () -> SafeHttpGet.send(client, request("/trickle"), HttpResponse.BodyHandlers.ofString(), DEADLINE));

        assertWithinDeadline(start);
        server.assertClientDroppedConnection();
    }

    @Test
    void bodyThatStallsCompletely_afterHeaders_isCutOffToo() {
        // Not a trickle: headers, then silence with the connection held open.
        long start = System.nanoTime();

        assertThrows(HttpTimeoutException.class, () -> {
            HttpResponse<InputStream> response =
                    SafeHttpGet.send(client, request("/stall"), HttpResponse.BodyHandlers.ofInputStream(), DEADLINE);
            SafeHttpGet.readCappedBytes(response.body(), 1_000_000);
        });

        assertWithinDeadline(start);
        server.assertClientDroppedConnection();
    }

    @Test
    void headersThatNeverArrive_areCutOffAtTheDeadline_evenWithNoRequestTimeout() {
        // No HttpRequest.timeout at all: the total deadline has to cover the headers phase by
        // itself, not rely on a per-request timeout a call site might forget.
        HttpRequest noTimeout = HttpRequest.newBuilder(URI.create(server.url("/silent"))).GET().build();
        long start = System.nanoTime();

        assertThrows(
                HttpTimeoutException.class,
                () -> SafeHttpGet.send(client, noTimeout, HttpResponse.BodyHandlers.ofString(), DEADLINE));

        assertWithinDeadline(start);
        server.assertClientDroppedConnection();
    }

    @Test
    void redirectFollowingGet_holdsEveryHopAndTheBodyToOneDeadline() {
        // /redirect answers 302 -> /trickle. The redirect loop must not grant the second hop a
        // fresh budget, and the final body is on the same clock as the first hop's connect.
        long start = System.nanoTime();

        assertThrows(HttpTimeoutException.class, () -> {
            HttpResponse<InputStream> response = SafeHttpGet.followRedirects(
                            client, server.url("/redirect"), Duration.ofMillis(300), DEADLINE, "test-agent",
                            HttpResponse.BodyHandlers.ofInputStream(), 5, host -> {})
                    .response();
            SafeHttpGet.readCappedUtf8(response.body(), 1_000_000);
        });

        assertWithinDeadline(start);
        assertEquals(2, server.requestsSeen(), "expected the redirect to have been followed");
    }

    @Test
    void redirectFollowingGet_discardingMode_isCutOffToo() {
        long start = System.nanoTime();

        assertThrows(
                HttpTimeoutException.class,
                () -> SafeHttpGet.followRedirects(
                        client, server.url("/redirect"), Duration.ofMillis(300), DEADLINE, "test-agent",
                        HttpResponse.BodyHandlers.discarding(), 5, host -> {}));

        assertWithinDeadline(start);
    }

    @Test
    void interruptingTheCaller_abortsTheExchange() throws Exception {
        // What HostFanOut's per-host cancel and the worker's per-job deadline rely on.
        CountDownLatch finished = new CountDownLatch(1);
        Throwable[] thrown = new Throwable[1];
        Thread caller = new Thread(() -> {
            try {
                SafeHttpGet.send(
                        client, request("/trickle"), HttpResponse.BodyHandlers.discarding(), Duration.ofSeconds(20));
            } catch (Throwable t) {
                thrown[0] = t;
            } finally {
                finished.countDown();
            }
        });
        caller.start();
        server.awaitRequest();

        caller.interrupt();

        assertTrue(finished.await(5, TimeUnit.SECONDS), "an interrupted send must return promptly");
        assertTrue(thrown[0] instanceof InterruptedException, String.valueOf(thrown[0]));
        server.assertClientDroppedConnection();
    }

    @Test
    void wellBehavedResponse_isUnaffected_inEveryMode() throws Exception {
        HttpResponse<InputStream> streamed =
                SafeHttpGet.send(client, request("/ok"), HttpResponse.BodyHandlers.ofInputStream(), DEADLINE);
        assertEquals("hello", SafeHttpGet.readCappedUtf8(streamed.body(), 1_000));

        HttpResponse<String> string =
                SafeHttpGet.send(client, request("/ok"), HttpResponse.BodyHandlers.ofString(), DEADLINE);
        assertEquals("hello", string.body());

        HttpResponse<Void> discarded =
                SafeHttpGet.send(client, request("/ok"), HttpResponse.BodyHandlers.discarding(), DEADLINE);
        assertEquals(200, discarded.statusCode());
        assertEquals("yes", discarded.headers().firstValue("x-test").orElse(null));

        // A fully-read stream must not be disturbed by its (now pointless) deadline passing.
        Thread.sleep(DEADLINE.toMillis() + 200);
        assertFalse(Thread.currentThread().isInterrupted());
    }

    @Test
    void sizeCapStillApplies_independentlyOfTheDeadline() throws Exception {
        HttpResponse<InputStream> response =
                SafeHttpGet.send(client, request("/ok"), HttpResponse.BodyHandlers.ofInputStream(), DEADLINE);

        assertEquals("hel", SafeHttpGet.readCappedUtf8(response.body(), 3));
    }

    private static void assertWithinDeadline(long startNanos) {
        long elapsed = millisSince(startNanos);
        assertTrue(
                elapsed <= DEADLINE.toMillis() + SLACK_MS,
                "took " + elapsed + "ms against a " + DEADLINE.toMillis() + "ms total deadline");
    }

    /**
     * A minimal hand-rolled HTTP/1.1 server (raw sockets, loopback only): the JDK's built-in
     * com.sun.net.httpserver cannot easily hold a response half-sent, and what is being tested is
     * precisely a peer that does. Paths: /ok (complete small body), /trickle (headers, then one
     * byte every 100ms, forever unless {@link #trickleThenFinishAfter} was called), /stall
     * (headers, then nothing), /silent (accepts the request and never answers), /redirect (302 to
     * /trickle).
     */
    private static final class TarpitServer implements AutoCloseable {

        private final ServerSocket listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        private final List<Socket> connections = new CopyOnWriteArrayList<>();
        private final AtomicInteger requests = new AtomicInteger();
        private final CountDownLatch firstRequest = new CountDownLatch(1);
        private final CountDownLatch clientDropped = new CountDownLatch(1);
        private volatile long finishTrickleAtNanos = Long.MAX_VALUE;
        private volatile boolean closed;

        TarpitServer() throws IOException {
            Thread acceptor = new Thread(this::acceptLoop, "tarpit-acceptor");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        String url(String path) {
            return "http://127.0.0.1:" + listener.getLocalPort() + path;
        }

        void trickleThenFinishAfter(Duration duration) {
            finishTrickleAtNanos = System.nanoTime() + duration.toNanos();
        }

        int requestsSeen() {
            return requests.get();
        }

        void awaitRequest() throws InterruptedException {
            assertTrue(firstRequest.await(5, TimeUnit.SECONDS), "server never saw the request");
        }

        /** The server keeps writing (or, for /stall and /silent, polling the socket) and notices when the peer has gone - which is how "the client really closed the connection" is observed. */
        void assertClientDroppedConnection() {
            try {
                assertTrue(
                        clientDropped.await(5, TimeUnit.SECONDS),
                        "the client never closed its connection - the exchange was abandoned, not aborted");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError(e);
            }
        }

        private void acceptLoop() {
            while (!closed) {
                try {
                    Socket socket = listener.accept();
                    connections.add(socket);
                    Thread handler = new Thread(() -> handle(socket), "tarpit-connection");
                    handler.setDaemon(true);
                    handler.start();
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void handle(Socket socket) {
            try (socket) {
                BufferedReader in =
                        new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
                OutputStream out = socket.getOutputStream();
                while (true) {
                    String requestLine = in.readLine();
                    if (requestLine == null) {
                        return;
                    }
                    String header;
                    while ((header = in.readLine()) != null && !header.isEmpty()) {
                        // skip request headers
                    }
                    requests.incrementAndGet();
                    firstRequest.countDown();
                    String path = requestLine.split(" ")[1];
                    switch (path) {
                        case "/ok" -> write(out, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Test: yes\r\n\r\nhello");
                        case "/redirect" -> write(
                                out, "HTTP/1.1 302 Found\r\nLocation: /trickle\r\nContent-Length: 0\r\n\r\n");
                        case "/trickle" -> {
                            write(out, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n");
                            while (System.nanoTime() < finishTrickleAtNanos) {
                                write(out, "1\r\nx\r\n");
                                Thread.sleep(100);
                            }
                            write(out, "0\r\n\r\n");
                        }
                        case "/stall" -> {
                            write(out, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\nxx");
                            waitForPeerToGo(socket);
                            return;
                        }
                        default -> { // "/silent"
                            waitForPeerToGo(socket);
                            return;
                        }
                    }
                }
            } catch (IOException e) {
                // A write failing or a read hitting EOF/reset is the client having gone away.
                if (!closed) {
                    clientDropped.countDown();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        private static void write(OutputStream out, String text) throws IOException {
            out.write(text.getBytes(StandardCharsets.US_ASCII));
            out.flush();
        }

        /** Blocks until the client closes its end (read returns -1 or throws), then records it. */
        private void waitForPeerToGo(Socket socket) throws IOException {
            try {
                while (socket.getInputStream().read() >= 0) {
                    // the client is not expected to send anything more
                }
            } finally {
                if (!closed) {
                    clientDropped.countDown();
                }
            }
        }

        @Override
        public void close() throws IOException {
            closed = true;
            listener.close();
            for (Socket socket : connections) {
                socket.close();
            }
        }
    }
}
