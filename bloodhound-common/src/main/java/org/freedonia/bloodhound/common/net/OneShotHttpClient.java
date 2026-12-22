package org.freedonia.bloodhound.common.net;

import java.io.IOException;
import java.net.http.HttpClient;

/**
 * Runs one exchange on a client built just for it, then releases that client's threads.
 *
 * <p>Every {@link HttpClient} owns a selector thread and an executor, and an unclosed one keeps
 * them until the garbage collector happens to notice it is unreachable. Code that builds a client
 * per probe therefore leaks threads at the rate it probes: on prod that repeatedly drove workers
 * into their container's pids limit ("unable to create native thread"), failing jobs and silently
 * turning individual probes into "unreachable". A client held for the life of the process does not
 * need this; one built inside a method does.
 */
public final class OneShotHttpClient {

    @FunctionalInterface
    public interface Exchange<T> {
        T run(HttpClient client) throws IOException, InterruptedException;
    }

    private OneShotHttpClient() {}

    /**
     * {@code exchange} must finish reading any streamed body before returning. Uses {@code
     * shutdownNow()}, not {@code close()}: close() waits for in-flight exchanges, so a stalling
     * host could hold the caller past its own deadline.
     */
    public static <T> T call(HttpClient.Builder builder, Exchange<T> exchange) throws IOException, InterruptedException {
        HttpClient client = builder.build();
        try {
            return exchange.run(client);
        } finally {
            client.shutdownNow();
        }
    }
}
