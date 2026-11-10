package org.freedonia.bloodhound.worker.modules.typosquat;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Drives TyposquatScreenshotter against an in-process fake of the browserless sidecar on
 * loopback (the sidecar address itself is trusted configuration, never SSRF-checked), plus pure
 * tests of the hand-off and final-destination checks. No real browser or external DNS needed.
 */
class TyposquatScreenshotterTest {

    private static final byte[] FAKE_PNG = {(byte) 0x89, 'P', 'N', 'G', 1, 2, 3};
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private HttpServer sidecar;
    private final AtomicInteger requests = new AtomicInteger();
    private final List<String> requestBodies = new ArrayList<>();
    private volatile Map<String, String> responseHeaders = Map.of();
    private volatile int responseStatus = 200;
    private TyposquatScreenshotter screenshotter;

    @BeforeEach
    void startFakeSidecar() throws Exception {
        sidecar = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        sidecar.createContext("/screenshot", exchange -> {
            requests.incrementAndGet();
            synchronized (requestBodies) {
                requestBodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            }
            responseHeaders.forEach((k, v) -> exchange.getResponseHeaders().add(k, v));
            exchange.getResponseHeaders().add("Content-Type", "image/png");
            exchange.sendResponseHeaders(responseStatus, FAKE_PNG.length);
            exchange.getResponseBody().write(FAKE_PNG);
            exchange.close();
        });
        sidecar.start();
        screenshotter = new TyposquatScreenshotter(
                "http://" + sidecar.getAddress().getHostString() + ":" + sidecar.getAddress().getPort(), "test-token");
    }

    @AfterEach
    void stopFakeSidecar() {
        sidecar.stop(0);
    }

    // --- capture(): fail closed before anything reaches the sidecar ---

    @Test
    void capture_unresolvableHostname_refused_sidecarNeverCalled() {
        // ".invalid" never resolves (RFC 2606). requireSafeIfResolvable used to wave this through.
        assertThat(screenshotter.capture("definitely-not-a-real-host.invalid")).isNull();
        assertThat(requests).hasValue(0);
    }

    @Test
    void capture_hostnamesJavaAndChromiumParseDifferently_refused_sidecarNeverCalled() {
        // Java: 12.0.0.5 (public) / an unresolvable name. Chromium: 10.0.0.5 / 127.0.0.1.
        assertThat(screenshotter.capture("012.0.0.5")).isNull();
        assertThat(screenshotter.capture("0x7f.1")).isNull();
        assertThat(screenshotter.capture("foo.0x7f")).isNull();
        assertThat(requests).hasValue(0);
    }

    @Test
    void capture_privateLiteralsAndLocalNames_refused_sidecarNeverCalled() {
        assertThat(screenshotter.capture("127.0.0.1")).isNull();
        assertThat(screenshotter.capture("172.20.0.10")).isNull();
        assertThat(screenshotter.capture("localhost")).isNull();
        assertThat(screenshotter.capture("app.localhost")).isNull();
        assertThat(screenshotter.capture("central-server")).isNull();
        assertThat(screenshotter.capture("example.com:8080")).isNull();
        assertThat(screenshotter.capture("user@example.com")).isNull();
        assertThat(screenshotter.capture(null)).isNull();
        assertThat(requests).hasValue(0);
    }

    @Test
    void isPlainPublicStyleHostname_acceptsOrdinaryAndPunycodeNames() {
        assertThat(TyposquatScreenshotter.isPlainPublicStyleHostname("example.com")).isTrue();
        assertThat(TyposquatScreenshotter.isPlainPublicStyleHostname("xn--exmple-cua.com")).isTrue();
        assertThat(TyposquatScreenshotter.isPlainPublicStyleHostname("10.0.0.1.example.com")).isTrue();
        assertThat(TyposquatScreenshotter.isPlainPublicStyleHostname("a-b.example.co.uk")).isTrue();
    }

    // --- doCapture(): what the browser actually loaded ---

    @Test
    void doCapture_publicFinalDestination_returnsTheImage() throws Exception {
        responseHeaders = Map.of("X-Response-URL", "https://www.example.com/", "X-Response-IP", "93.184.215.14");
        assertThat(screenshotter.doCapture("https://example.com/")).isEqualTo(FAKE_PNG);
    }

    @Test
    void doCapture_redirectedToAnInternalAddressByName_discarded() throws Exception {
        // The case rejectRequestPattern cannot see: a DNS name whose A record is internal.
        responseHeaders = Map.of("X-Response-URL", "http://int.attacker.test:8080/swagger-ui/index.html",
                "X-Response-IP", "172.20.0.10");
        assertThat(screenshotter.doCapture("https://example.com/")).isNull();
    }

    @Test
    void doCapture_noFinalDestinationHeaders_discarded() throws Exception {
        responseHeaders = Map.of();
        assertThat(screenshotter.doCapture("https://example.com/")).isNull();
    }

    @Test
    void doCapture_non200_stillNull() throws Exception {
        responseStatus = 500;
        responseHeaders = Map.of("X-Response-URL", "https://example.com/", "X-Response-IP", "93.184.215.14");
        assertThat(screenshotter.doCapture("https://example.com/")).isNull();
    }

    @Test
    void doCapture_sendsTheRejectPatternsAndTheUrl() throws Exception {
        responseHeaders = Map.of("X-Response-URL", "https://example.com/", "X-Response-IP", "93.184.215.14");
        screenshotter.doCapture("https://example.com/");

        JsonNode body = MAPPER.readTree(requestBodies.get(0));
        assertThat(body.path("url").asText()).isEqualTo("https://example.com/");
        assertThat(body.path("options").path("type").asText()).isEqualTo("png");
        assertThat(body.path("viewport").path("width").asInt()).isEqualTo(800);
        List<String> sent = new ArrayList<>();
        body.path("rejectRequestPattern").forEach(n -> sent.add(n.asText()));
        assertThat(sent).containsExactlyElementsOf(TyposquatScreenshotter.REJECT_REQUEST_PATTERNS);
    }

    // --- finalDestinationProblem(): pure ---

    @Test
    void finalDestination_publicIpv4AndIpv6_ok() {
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", "93.184.215.14")).isNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/a?b={c}|d^", "93.184.215.14"))
                .isNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", "[2606:4700:4700::1111]"))
                .isNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("http://93.184.215.14:80/", "93.184.215.14")).isNull();
    }

    @Test
    void finalDestination_privateOrLoopbackConnectedIp_problem() {
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", "127.0.0.1")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", "10.64.0.1")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", "169.254.169.254")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", "[::1]")).isNotNull();
        // browserless reports IPv4-mapped addresses in this bracketed hex form.
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", "[::ffff:ac12:3]")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", "[fd00::1]")).isNotNull();
    }

    @Test
    void finalDestination_privateOrLocalHostInTheUrl_problem() {
        assertThat(TyposquatScreenshotter.finalDestinationProblem("http://172.20.0.10:8080/", "93.184.215.14")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("http://[::1]:8000/", "93.184.215.14")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("http://localhost:3000/", "93.184.215.14")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("http://x.localhost/", "93.184.215.14")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("http://worker-gateway:8080/", "93.184.215.14")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("http://user:pw@127.0.0.1/", "93.184.215.14")).isNotNull();
    }

    @Test
    void finalDestination_nonHttpOrMalformed_problem() {
        assertThat(TyposquatScreenshotter.finalDestinationProblem("file:///etc/passwd", "93.184.215.14")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("chrome-error://chromewebdata/", "93.184.215.14")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("about:blank", "93.184.215.14")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("not a url", "93.184.215.14")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", "example.com")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", "")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem(null, "93.184.215.14")).isNotNull();
        assertThat(TyposquatScreenshotter.finalDestinationProblem("https://example.com/", null)).isNotNull();
    }

    // --- rejectRequestPattern: Chromium-canonical URLs ---

    private static boolean rejected(String canonicalUrl) {
        return TyposquatScreenshotter.REJECT_REQUEST_PATTERNS.stream()
                .anyMatch(p -> Pattern.compile(p).matcher(canonicalUrl).find());
    }

    @Test
    void rejectPatterns_blockPrivateAndLocalDestinations() {
        assertThat(rejected("http://127.0.0.1:8080/")).isTrue();
        assertThat(rejected("http://0.0.0.0/")).isTrue();
        assertThat(rejected("http://10.0.0.5/x")).isTrue();
        assertThat(rejected("http://172.20.0.10:8080/swagger-ui/index.html")).isTrue();
        assertThat(rejected("http://172.31.255.1/")).isTrue();
        assertThat(rejected("http://192.168.1.1/")).isTrue();
        assertThat(rejected("http://169.254.169.254/latest/meta-data/")).isTrue();
        assertThat(rejected("http://100.64.0.1/")).isTrue();
        assertThat(rejected("http://100.127.255.255/")).isTrue();
        assertThat(rejected("http://[::1]:3000/")).isTrue();
        assertThat(rejected("http://[::ffff:ac12:3]/landing")).isTrue();
        assertThat(rejected("http://localhost:8000/")).isTrue();
        assertThat(rejected("http://localhost./")).isTrue();
        assertThat(rejected("http://api.localhost/")).isTrue();
        assertThat(rejected("http://worker-gateway:8080/api/v1/jobs/claim")).isTrue();
        assertThat(rejected("http://central-server:8080/")).isTrue();
        assertThat(rejected("ws://127.0.0.1:9222/devtools")).isTrue();
        assertThat(rejected("http://user:pw@127.0.0.1/")).isTrue();
        assertThat(rejected("http://user@localhost/")).isTrue();
    }

    @Test
    void rejectPatterns_allowOrdinaryPublicDestinations() {
        assertThat(rejected("https://example.com/")).isFalse();
        assertThat(rejected("https://www.example.com:8443/app.js")).isFalse();
        assertThat(rejected("https://fonts.googleapis.com/css2?family=Inter")).isFalse();
        assertThat(rejected("https://172.217.16.142/")).isFalse(); // 172.217 is public, outside 172.16/12
        assertThat(rejected("https://100.24.1.1/")).isFalse(); // outside 100.64/10
        assertThat(rejected("https://11.0.0.1/")).isFalse();
        assertThat(rejected("https://cdn.example.com/10.0.0.1/img.png")).isFalse(); // IP in the path only
        assertThat(rejected("https://10.example.com/")).isFalse();
        assertThat(rejected("data:image/png;base64,AAAA")).isFalse();
    }
}
