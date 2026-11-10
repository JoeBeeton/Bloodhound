package org.freedonia.bloodhound.worker;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.freedonia.bloodhound.worker.jobpoll.dto.WorkerScopedRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.web.client.RestClient;

/**
 * The worker's RestClient to central-server used to have no timeouts of any kind. Everything the
 * worker says to central-server goes through it - claim, heartbeat, result, fail - including the
 * failure report for a job that blew its deadline, which is sent immediately before a possible
 * process exit. These tests hold the configured client to a server that accepts the connection
 * and then says nothing, and to one that answers too slowly, and require the call to give up.
 *
 * <p>Real loopback sockets and the real bean factory method (with the timeouts shortened), not
 * mocks: the property under test is what the configured request factory actually does.
 */
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class CentralServerClientTimeoutTest {

    private static RestClient clientFor(ServerSocket server) {
        return WorkerApplication.centralServerClient(
                "http://127.0.0.1:" + server.getLocalPort(), "test-key", Duration.ofMillis(500), Duration.ofMillis(500));
    }

    /** Accepts one connection, reads the request, then runs {@code respond}; keeps the socket open until the test ends. */
    private static void serveOnce(ServerSocket server, ThrowingConsumer<OutputStream> respond) {
        Thread thread = new Thread(() -> {
            try (Socket socket = server.accept()) {
                BufferedReader in =
                        new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
                String line;
                while ((line = in.readLine()) != null && !line.isEmpty()) {
                    // request headers
                }
                respond.accept(socket.getOutputStream());
                Thread.sleep(20_000);
            } catch (Exception ignored) {
                // test over
            }
        });
        thread.setDaemon(true);
        thread.start();
    }

    @FunctionalInterface
    private interface ThrowingConsumer<T> {
        void accept(T value) throws Exception;
    }

    @Test
    void serverThatNeverAnswers_failsTheCallAtTheReadTimeout_forPostAndForPatch() throws Exception {
        for (boolean patch : new boolean[] {false, true}) {
            try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                serveOnce(server, out -> {});
                RestClient client = clientFor(server);
                long start = System.nanoTime();

                // PATCH is what the heartbeat uses; it must work with the chosen request factory
                // at all (HttpURLConnection's does not support it) as well as time out.
                assertThatThrownBy(() -> (patch ? client.patch() : client.post())
                                .uri("/api/v1/jobs/{id}/heartbeat", "job-1")
                                .body(new WorkerScopedRequest("worker-1"))
                                .retrieve()
                                .toBodilessEntity())
                        .isInstanceOf(Exception.class);

                long elapsedMs = (System.nanoTime() - start) / 1_000_000;
                assertThat(elapsedMs).as(patch ? "PATCH" : "POST").isBetween(300L, 5_000L);
            }
        }
    }

    @Test
    void healthyServer_isUnaffected_andReceivesTheApiKeyHeader() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            StringBuilder seenRequest = new StringBuilder();
            Thread thread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    BufferedReader in = new BufferedReader(
                            new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
                    String line;
                    while ((line = in.readLine()) != null && !line.isEmpty()) {
                        seenRequest.append(line).append('\n');
                    }
                    socket.getOutputStream()
                            .write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
                                    .getBytes(StandardCharsets.US_ASCII));
                    socket.getOutputStream().flush();
                } catch (Exception ignored) {
                }
            });
            thread.setDaemon(true);
            thread.start();

            var response = clientFor(server)
                    .patch()
                    .uri("/api/v1/jobs/{id}/heartbeat", "job-1")
                    .body(new WorkerScopedRequest("worker-1"))
                    .retrieve()
                    .toBodilessEntity();

            thread.join(2_000);
            assertThat(response.getStatusCode().value()).isEqualTo(204);
            assertThat(seenRequest.toString())
                    .startsWith("PATCH /api/v1/jobs/job-1/heartbeat")
                    .containsIgnoringCase("x-worker-api-key: test-key");
        }
    }

    @Test
    void productionTimeouts_areTheDocumentedOnes() {
        assertThat(WorkerApplication.CENTRAL_SERVER_CONNECT_TIMEOUT).isEqualTo(Duration.ofSeconds(5));
        assertThat(WorkerApplication.CENTRAL_SERVER_READ_TIMEOUT).isEqualTo(Duration.ofSeconds(30));
    }

    @Test
    void serverThatSendsHeadersThenTricklesTheBody_doesNotHoldTheCallIndefinitely() throws Exception {
        // The JDK client's own request timeout stops at response headers (see SafeHttpGet#send).
        // Spring's JdkClientHttpRequestFactory applies its read timeout to the body as well -
        // this is the test that says so, for the one response the worker actually reads a body
        // from (the claim). 200 bytes promised, one every 100ms: 20 seconds if nothing stops it.
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            serveOnce(server, out -> {
                out.write("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 200\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
                for (int i = 0; i < 200; i++) {
                    out.write('x');
                    out.flush();
                    Thread.sleep(100);
                }
            });
            long start = System.nanoTime();

            assertThatThrownBy(() -> clientFor(server)
                            .post()
                            .uri("/api/v1/jobs/claim")
                            .body(new WorkerScopedRequest("worker-1"))
                            .retrieve()
                            .body(String.class))
                    .isInstanceOf(Exception.class);

            assertThat((System.nanoTime() - start) / 1_000_000).isLessThan(8_000);
        }
    }
}
