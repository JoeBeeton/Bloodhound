package org.freedonia.bloodhound.worker.modules.tls;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.freedonia.bloodhound.common.net.ScanUserAgent;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The real fetcher against a loopback HTTP server. The server is reached without touching the SSRF
 * check in production code: the test replaces only the DNS lookup (answering with a public
 * documentation address, 192.0.2.10, which the SSRF check accepts) and the dial (which connects
 * to the loopback server instead of that address). A lookup that answers with a private or
 * loopback address is still refused by the fetcher's own, non-replaceable check.
 */
@Timeout(30)
class AiaIssuerFetcherTest {

    private static final String URL = "http://crt.example.test/issuer.crt";
    private static final String ROOT_DN = "CN=Example Root CA";
    private static final String MID_DN = "CN=Example Intermediate CA";

    private static KeyPair rootKey;
    private static KeyPair midKey;
    private static X509Certificate root;
    private static X509Certificate mid;
    private static X509Certificate leaf;

    private ServerSocket server;
    private final List<String> requests = new CopyOnWriteArrayList<>();
    private final AtomicInteger connections = new AtomicInteger();

    @BeforeAll
    static void buildPki() throws Exception {
        rootKey = TestCertificates.rsa();
        midKey = TestCertificates.rsa();
        root = TestCertificates.certificate(ROOT_DN, ROOT_DN, rootKey.getPublic(), rootKey.getPrivate(), true, 2, List.of());
        mid = TestCertificates.certificate(MID_DN, ROOT_DN, midKey.getPublic(), rootKey.getPrivate(), true, 1, List.of());
        leaf = TestCertificates.certificate(
                "CN=www.example.com", MID_DN, TestCertificates.rsa().getPublic(), midKey.getPrivate(), false, -1,
                List.of(URL));
    }

    @AfterEach
    void stop() throws Exception {
        if (server != null) {
            server.close();
        }
    }

    /** One-connection-at-a-time server; {@code respond} writes the whole reply for a request head. */
    private void serve(Function<String, byte[]> respond) throws Exception {
        serveRaw((socket, head) -> {
            OutputStream out = socket.getOutputStream();
            out.write(respond.apply(head));
            out.flush();
        });
    }

    @FunctionalInterface
    private interface Handler {
        void handle(Socket socket, String head) throws Exception;
    }

    private void serveRaw(Handler handler) throws Exception {
        server = new ServerSocket();
        server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
        Thread thread = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    connections.incrementAndGet();
                    String head = readHead(socket.getInputStream());
                    requests.add(head);
                    handler.handle(socket, head);
                } catch (Exception closed) {
                    // the client gave up, or the test is over
                }
            }
        }, "aia-test-server");
        thread.setDaemon(true);
        thread.start();
    }

    private static String readHead(InputStream in) throws Exception {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int matched = 0;
        byte[] end = {'\r', '\n', '\r', '\n'};
        while (matched < 4) {
            int b = in.read();
            if (b < 0) {
                break;
            }
            head.write(b);
            matched = b == end[matched] ? matched + 1 : (b == '\r' ? 1 : 0);
        }
        return head.toString(StandardCharsets.ISO_8859_1);
    }

    private static byte[] response(String statusAndHeaders, byte[] body) {
        byte[] head = (statusAndHeaders + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] all = new byte[head.length + body.length];
        System.arraycopy(head, 0, all, 0, head.length);
        System.arraycopy(body, 0, all, head.length, body.length);
        return all;
    }

    private static byte[] ok(byte[] body) {
        return response("HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nContent-Length: " + body.length, body);
    }

    /** Lookup answers a public documentation address; the dial goes to the loopback server instead. */
    private AiaIssuerFetcher fetcher(Duration deadline, int readTimeoutMs) {
        AtomicInteger dialledPort = new AtomicInteger();
        return new AiaIssuerFetcher(
                host -> InetAddress.getByAddress(host, new byte[] {(byte) 192, 0, 2, 10}),
                (address, port, timeoutMs) -> {
                    assertThat(address.getHostAddress()).isEqualTo("192.0.2.10");
                    assertThat(port).isEqualTo(80);
                    dialledPort.set(port);
                    Socket socket = new Socket(java.net.Proxy.NO_PROXY);
                    socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), server.getLocalPort()), timeoutMs);
                    return socket;
                },
                readTimeoutMs,
                deadline);
    }

    private AiaIssuerFetcher fetcher() {
        return fetcher(AiaIssuerFetcher.FETCH_DEADLINE, AiaIssuerFetcher.READ_TIMEOUT_MS);
    }

    // ---- bodies ----

    @Test
    void derBody_parsed_andTheRequestCarriesNothingButFixedHeaders() throws Exception {
        serve(head -> ok(encoded(mid)));
        AiaIssuerFetcher.Result result = fetcher().fetch(URL, Duration.ofSeconds(4));

        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.OK);
        assertThat(result.certificates()).containsExactly(mid);
        assertThat(requests).singleElement().satisfies(head -> {
            assertThat(head).startsWith("GET /issuer.crt HTTP/1.0\r\n");
            List<String> headerNames = head.lines().skip(1).filter(l -> !l.isEmpty())
                    .map(l -> l.substring(0, l.indexOf(':')).toLowerCase(java.util.Locale.ROOT)).toList();
            assertThat(headerNames).containsExactly("host", "user-agent", "accept", "connection");
            assertThat(head).contains("\r\nHost: crt.example.test\r\n")
                    .contains("\r\nUser-Agent: " + ScanUserAgent.VALUE + "\r\n")
                    .doesNotContainIgnoringCase("cookie")
                    .doesNotContainIgnoringCase("authorization")
                    .doesNotContain("www.example.com");
        });
    }

    @Test
    void pemBody_parsed() throws Exception {
        String pem = "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(encoded(mid))
                + "\n-----END CERTIFICATE-----\n";
        serve(head -> ok(pem.getBytes(StandardCharsets.US_ASCII)));
        AiaIssuerFetcher.Result result = fetcher().fetch(URL, Duration.ofSeconds(4));
        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.OK);
        assertThat(result.certificates()).containsExactly(mid);
    }

    @Test
    void pkcs7Bundle_parsed() throws Exception {
        byte[] p7c = CertificateFactory.getInstance("X.509").generateCertPath(List.of(mid, root)).getEncoded("PKCS7");
        serve(head -> ok(p7c));
        AiaIssuerFetcher.Result result = fetcher().fetch(URL, Duration.ofSeconds(4));
        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.OK);
        assertThat(result.certificates()).containsExactlyInAnyOrder(mid, root);
    }

    @Test
    void noContentLength_bodyReadToEndOfStream() throws Exception {
        serve(head -> response("HTTP/1.0 200 OK", encoded(mid)));
        assertThat(fetcher().fetch(URL, Duration.ofSeconds(4)).certificates()).containsExactly(mid);
    }

    @Test
    void garbageBody_unusable() throws Exception {
        serve(head -> ok("<html>not a certificate</html>".getBytes(StandardCharsets.US_ASCII)));
        AiaIssuerFetcher.Result result = fetcher().fetch(URL, Duration.ofSeconds(4));
        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.UNUSABLE);
        assertThat(result.certificates()).isEmpty();
    }

    @Test
    void tooManyCertificatesInOneResponse_unusable() throws Exception {
        StringBuilder pem = new StringBuilder();
        for (int i = 0; i <= AiaIssuerFetcher.MAX_CERTIFICATES_PER_RESPONSE; i++) {
            pem.append("-----BEGIN CERTIFICATE-----\n")
                    .append(Base64.getMimeEncoder().encodeToString(encoded(mid)))
                    .append("\n-----END CERTIFICATE-----\n");
        }
        serve(head -> ok(pem.toString().getBytes(StandardCharsets.US_ASCII)));
        assertThat(fetcher().fetch(URL, Duration.ofSeconds(4)).status()).isEqualTo(AiaIssuerFetcher.Status.UNUSABLE);
    }

    @Test
    void oversizeContentLength_refusedWithoutReading() throws Exception {
        serve(head -> response("HTTP/1.1 200 OK\r\nContent-Length: " + (AiaIssuerFetcher.MAX_BODY_BYTES + 1), new byte[0]));
        AiaIssuerFetcher.Result result = fetcher().fetch(URL, Duration.ofSeconds(4));
        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.UNUSABLE);
        assertThat(result.reason()).contains("larger than");
    }

    @Test
    void oversizeBodyWithoutContentLength_refused() throws Exception {
        serve(head -> response("HTTP/1.0 200 OK", new byte[AiaIssuerFetcher.MAX_BODY_BYTES + 10]));
        AiaIssuerFetcher.Result result = fetcher().fetch(URL, Duration.ofSeconds(4));
        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.UNUSABLE);
        assertThat(result.reason()).contains("larger than");
    }

    @Test
    void chunkedResponse_refused() throws Exception {
        serve(head -> response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked", "0\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));
        assertThat(fetcher().fetch(URL, Duration.ofSeconds(4)).status()).isEqualTo(AiaIssuerFetcher.Status.UNUSABLE);
    }

    @Test
    void endlessHeaders_refused() throws Exception {
        serve(head -> ("HTTP/1.1 200 OK\r\nX-Pad: " + "a".repeat(AiaIssuerFetcher.MAX_HEADER_BYTES * 2))
                .getBytes(StandardCharsets.US_ASCII));
        assertThat(fetcher().fetch(URL, Duration.ofSeconds(4)).status()).isEqualTo(AiaIssuerFetcher.Status.UNUSABLE);
    }

    // ---- statuses ----

    @Test
    void redirect_notFollowed() throws Exception {
        serve(head -> response("HTTP/1.1 301 Moved Permanently\r\nLocation: http://crt.example.test/other.crt\r\nContent-Length: 0",
                new byte[0]));
        AiaIssuerFetcher.Result result = fetcher().fetch(URL, Duration.ofSeconds(4));
        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.UNUSABLE);
        assertThat(result.reason()).contains("redirect not followed");
        Thread.sleep(200);
        assertThat(connections.get()).isEqualTo(1);
    }

    @Test
    void serverError_unavailable_notFound_unusable() throws Exception {
        serve(head -> head.contains("/missing")
                ? response("HTTP/1.1 404 Not Found\r\nContent-Length: 0", new byte[0])
                : response("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0", new byte[0]));
        assertThat(fetcher().fetch(URL, Duration.ofSeconds(4)).status()).isEqualTo(AiaIssuerFetcher.Status.UNAVAILABLE);
        assertThat(fetcher().fetch("http://crt.example.test/missing", Duration.ofSeconds(4)).status())
                .isEqualTo(AiaIssuerFetcher.Status.UNUSABLE);
    }

    @Test
    void notHttp_unusable() throws Exception {
        serve(head -> "SSH-2.0-OpenSSH_9.6\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        assertThat(fetcher().fetch(URL, Duration.ofSeconds(4)).status()).isEqualTo(AiaIssuerFetcher.Status.UNUSABLE);
    }

    // ---- time ----

    @Test
    void slowDribbledResponse_cutOffAtTheDeadline() throws Exception {
        serveRaw((socket, head) -> {
            OutputStream out = socket.getOutputStream();
            out.write("HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            for (int i = 0; i < 2000; i++) {
                out.write(0x30);
                out.flush();
                Thread.sleep(100); // inside the per-read timeout every time
            }
        });
        long start = System.nanoTime();
        AiaIssuerFetcher.Result result = fetcher(Duration.ofSeconds(1), 3_000).fetch(URL, Duration.ofSeconds(4));
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.UNAVAILABLE);
        assertThat(result.reason()).isEqualTo("deadline exceeded");
        assertThat(elapsedMs).isBetween(900L, 3_000L);
    }

    @Test
    void callerBudgetSmallerThanTheFetchDeadline_wins() throws Exception {
        serveRaw((socket, head) -> Thread.sleep(5_000));
        long start = System.nanoTime();
        AiaIssuerFetcher.Result result = fetcher().fetch(URL, Duration.ofMillis(500));
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.UNAVAILABLE);
        assertThat(elapsedMs).isLessThan(2_000L);
    }

    @Test
    void slowDnsLookup_boundedByTheDeadline() {
        AiaIssuerFetcher slowDns = new AiaIssuerFetcher(
                host -> {
                    try {
                        Thread.sleep(10_000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return InetAddress.getByAddress(host, new byte[] {(byte) 192, 0, 2, 10});
                },
                (address, port, timeoutMs) -> {
                    throw new AssertionError("must not dial");
                },
                1_000,
                Duration.ofMillis(500));
        long start = System.nanoTime();
        AiaIssuerFetcher.Result result = slowDns.fetch(URL, Duration.ofSeconds(4));
        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.UNAVAILABLE);
        assertThat(result.reason()).isEqualTo("DNS lookup timed out");
        assertThat((System.nanoTime() - start) / 1_000_000).isLessThan(2_000L);
    }

    // ---- SSRF ----

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "0.0.0.0"})
    void lookupAnsweringAPrivateAddress_refusedBeforeAnyConnection(String address) {
        AiaIssuerFetcher fetcher = new AiaIssuerFetcher(
                host -> InetAddress.getByName(address),
                (a, port, timeoutMs) -> {
                    throw new AssertionError("must not dial " + a);
                },
                1_000,
                Duration.ofSeconds(2));
        AiaIssuerFetcher.Result result = fetcher.fetch(URL, Duration.ofSeconds(4));
        assertThat(result.status()).isEqualTo(AiaIssuerFetcher.Status.UNAVAILABLE);
        assertThat(result.reason()).isEqualTo("refused by the SSRF check");
    }

    /** The production lookup (SafeAddressValidator.resolveSafeAddress) refuses too; no DNS needed for these names. */
    @Test
    void productionFetcher_refusesBeforeTheNetwork() {
        AiaIssuerFetcher real = new AiaIssuerFetcher();
        for (String url : List.of(
                "https://crt.example.test/a.crt",
                "http://127.0.0.1/a.crt",
                "http://localhost/a.crt",
                "http://[::1]/a.crt",
                "ldap://crt.example.test/cn=ca")) {
            assertThat(real.fetch(url, Duration.ofSeconds(1)).status()).as(url).isEqualTo(AiaIssuerFetcher.Status.REFUSED_URL);
        }
    }

    // ---- URL policy ----

    @ParameterizedTest
    @ValueSource(strings = {
        "https://crt.example.test/ca.crt",
        "ftp://crt.example.test/ca.crt",
        "file:///etc/passwd",
        "ldap://crt.example.test/cn=ca?cACertificate",
        "gopher://crt.example.test/",
        "HTTP:/relative",
        "//crt.example.test/ca.crt",
        "http://user:pass@crt.example.test/ca.crt",
        "http://user@crt.example.test/ca.crt",
        "http://crt.example.test:8080/ca.crt",
        "http://crt.example.test:443/ca.crt",
        "http://crt.example.test:0/ca.crt",
        "http://127.0.0.1/ca.crt",
        "http://2130706433/ca.crt",
        "http://0x7f.1/ca.crt",
        "http://012.0.0.5/ca.crt",
        "http://[::1]/ca.crt",
        "http://[fd00::1]/ca.crt",
        "http://localhost/ca.crt",
        "http://intranet/ca.crt",
        "http://crt_ca.example.test/ca.crt",
        "http://crt.example.test/ca crt",
        "http://crt.example.test/ca\r\nX-Injected: 1",
        "http://crt.example.test/é.crt",
        "http://crt.example.test\\@evil.example/",
        "http:crt.example.test/ca.crt",
        ""
    })
    void refusedUrls(String url) {
        assertThat(AiaIssuerFetcher.parseUrl(url)).as(url).isNull();
    }

    @Test
    void overlongUrl_refused() {
        assertThat(AiaIssuerFetcher.parseUrl("http://crt.example.test/" + "a".repeat(AiaIssuerFetcher.MAX_URL_CHARS))).isNull();
        assertThat(AiaIssuerFetcher.parseUrl(null)).isNull();
    }

    @Test
    void acceptedUrls_hostAndRequestTarget() {
        assertThat(AiaIssuerFetcher.parseUrl("http://crt.example.test/ca.crt"))
                .isEqualTo(new AiaIssuerFetcher.Target("crt.example.test", "/ca.crt"));
        assertThat(AiaIssuerFetcher.parseUrl("HTTP://CRT.Example.TEST:80/ca.crt"))
                .isEqualTo(new AiaIssuerFetcher.Target("crt.example.test", "/ca.crt"));
        assertThat(AiaIssuerFetcher.parseUrl("http://crt.example.test"))
                .isEqualTo(new AiaIssuerFetcher.Target("crt.example.test", "/"));
        assertThat(AiaIssuerFetcher.parseUrl("http://crt.example.test./a/b.p7c?x=1#frag"))
                .isEqualTo(new AiaIssuerFetcher.Target("crt.example.test", "/a/b.p7c?x=1"));
        assertThat(AiaIssuerFetcher.parseUrl("http://r11.i.example-ca.test/"))
                .isEqualTo(new AiaIssuerFetcher.Target("r11.i.example-ca.test", "/"));
    }

    // ---- AIA extension ----

    @Test
    void caIssuerUrls_inOrder_ocspIgnored_capped() throws Exception {
        X509Certificate many = TestCertificates.certificate(
                "CN=www.example.com", MID_DN, TestCertificates.rsa().getPublic(), midKey.getPrivate(), false, -1,
                List.of("http://a.example.test/1.crt", "http://b.example.test/2.crt", "http://c.example.test/3.crt"));
        assertThat(AiaIssuerFetcher.caIssuerUrls(many, 2))
                .containsExactly("http://a.example.test/1.crt", "http://b.example.test/2.crt");
        assertThat(AiaIssuerFetcher.caIssuerUrls(leaf, 2)).containsExactly(URL);
        assertThat(AiaIssuerFetcher.caIssuerUrls(root, 2)).isEmpty();
    }

    // ---- through ChainCompleter, real fetcher ----

    @Test
    void completer_withRealFetcher_completesFromDerBody() throws Exception {
        serve(head -> ok(encoded(mid)));
        ChainCompleter.Result result = ChainCompleter.complete(
                List.of(leaf), "UNKNOWN", TestCertificates.trustManager(root), TestCertificates.anchors(root),
                fetcher()::fetch, ChainCompleter.TOTAL_BUDGET);
        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.COMPLETED);
    }

    @Test
    void completer_withRealFetcher_certificateThatDidNotIssueTheLeaf_notCompleted() throws Exception {
        KeyPair other = TestCertificates.rsa();
        X509Certificate impostor = TestCertificates.certificate(
                MID_DN, ROOT_DN, other.getPublic(), rootKey.getPrivate(), true, 1, List.of());
        serve(head -> ok(encoded(impostor)));
        ChainCompleter.Result result = ChainCompleter.complete(
                List.of(leaf), "UNKNOWN", TestCertificates.trustManager(root), TestCertificates.anchors(root),
                fetcher()::fetch, ChainCompleter.TOTAL_BUDGET);
        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.NOT_COMPLETED);
    }

    @Test
    void completer_withRealFetcher_nonCaCertificate_notCompleted() throws Exception {
        X509Certificate notCa = TestCertificates.certificate(
                MID_DN, ROOT_DN, midKey.getPublic(), rootKey.getPrivate(), false, -1, List.of());
        serve(head -> ok(encoded(notCa)));
        ChainCompleter.Result result = ChainCompleter.complete(
                List.of(leaf), "UNKNOWN", TestCertificates.trustManager(root), TestCertificates.anchors(root),
                fetcher()::fetch, ChainCompleter.TOTAL_BUDGET);
        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.NOT_COMPLETED);
    }

    private static byte[] encoded(X509Certificate cert) {
        try {
            return cert.getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
