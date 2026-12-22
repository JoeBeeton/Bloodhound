package org.freedonia.bloodhound.common.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class OneShotHttpClientTest {

    private static final int CALLS = 40;

    private HttpServer server;
    private URI uri;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            byte[] body = "hello".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/");
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void returnsStreamedBodyAndLeavesNoClientThreadsBehind() throws Exception {
        Set<Thread> before = clientThreads();
        for (int i = 0; i < CALLS; i++) {
            String body = OneShotHttpClient.call(HttpClient.newBuilder(), client -> {
                HttpResponse<InputStream> response = SafeHttpGet.send(
                        client, HttpRequest.newBuilder(uri).build(),
                        HttpResponse.BodyHandlers.ofInputStream(), Duration.ofSeconds(5));
                return SafeHttpGet.readCappedUtf8(response.body(), 100);
            });
            assertEquals("hello", body);
        }
        assertClientThreadsGone(before);
    }

    @Test
    void failedExchangeAlsoReleasesItsThreads() throws Exception {
        Set<Thread> before = clientThreads();
        for (int i = 0; i < CALLS; i++) {
            IOException thrown = assertThrows(
                    IOException.class,
                    () -> OneShotHttpClient.call(HttpClient.newBuilder(), client -> {
                        client.send(HttpRequest.newBuilder(uri).build(), HttpResponse.BodyHandlers.ofString());
                        throw new IOException("probe failed");
                    }));
            assertEquals("probe failed", thrown.getMessage());
        }
        assertClientThreadsGone(before);
    }

    private static void assertClientThreadsGone(Set<Thread> before) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        Set<Thread> left;
        do {
            left = clientThreads();
            left.removeAll(before);
            if (left.isEmpty()) {
                return;
            }
            Thread.sleep(20);
        } while (System.nanoTime() < deadline);
        fail("HttpClient threads still alive: " + left);
    }

    private static Set<Thread> clientThreads() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.getName().startsWith("HttpClient-"))
                .collect(Collectors.toSet());
    }
}
