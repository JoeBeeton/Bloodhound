package org.freedonia.bloodhound.common.net;

import java.io.Closeable;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * A total wall-clock deadline for a raw-socket conversation: closes the socket from a watchdog
 * thread when the deadline passes, which makes whatever read or write is blocked on it throw.
 * The raw-socket counterpart to {@link SafeHttpGet#send}.
 *
 * <p>Why {@code Socket.setSoTimeout} is not enough on its own: it bounds each individual
 * {@code read()} call, and the clock restarts every time a byte arrives. A hostile peer that
 * sends one byte just inside the timeout, forever, never trips it - so a read loop
 * ({@code readLine()}, {@code readNBytes(n)}, anything that keeps reading until a delimiter or a
 * count) is bounded only by how many bytes it is prepared to accept, times the timeout. For a
 * 200 KB cap and an 8-second SO_TIMEOUT that is over two weeks. The same security review that
 * found HTTP body reads had no deadline (see {@link SafeHttpGet#send}) flagged the socket readers
 * with this shape; this class is the shared fix. SO_TIMEOUT stays in place at every call site as
 * the per-read bound - this adds the bound on the whole exchange.
 *
 * <p>Usage - the guard goes in the same try-with-resources as the socket, after it:
 * <pre>{@code
 * try (Socket socket = new Socket();
 *         IoDeadline.Guard deadline = IoDeadline.closeAfter(socket, Duration.ofSeconds(20))) {
 *     ... connect, setSoTimeout, talk ...
 * }
 * }</pre>
 * Closing the guard (normal completion) disarms it. Resources close in reverse order, so the
 * guard is always disarmed before the socket's own close runs. {@link Guard#expired()} and
 * {@link Guard#explain} let a caller that wants to distinguish "we cut it off" from an ordinary
 * I/O failure tell which one it got.
 */
public final class IoDeadline {

    private IoDeadline() {}

    /** One daemon thread; all it does is call {@code close()}, which never blocks on the peer. Same shape as SafeHttpGet's own body watchdog, kept separate so neither can delay the other. */
    private static final ScheduledThreadPoolExecutor WATCHDOG = newWatchdog();

    private static ScheduledThreadPoolExecutor newWatchdog() {
        ScheduledThreadPoolExecutor watchdog = new ScheduledThreadPoolExecutor(1, runnable -> {
            Thread thread = new Thread(runnable, "io-deadline-watchdog");
            thread.setDaemon(true);
            return thread;
        });
        watchdog.setRemoveOnCancelPolicy(true);
        return watchdog;
    }

    /** Arms a deadline on {@code resource}: it is closed if the returned guard has not itself been closed within {@code deadline}. */
    public static Guard closeAfter(Closeable resource, Duration deadline) {
        return new Guard(resource, deadline);
    }

    public static final class Guard implements AutoCloseable {

        private final Duration deadline;
        private final ScheduledFuture<?> expiry;
        private volatile boolean expired;

        private Guard(Closeable resource, Duration deadline) {
            this.deadline = deadline;
            this.expiry = WATCHDOG.schedule(
                    () -> {
                        expired = true;
                        try {
                            resource.close();
                        } catch (IOException ignored) {
                            // the point was to unblock the reader; nothing useful to report
                        }
                    },
                    deadline.toNanos(),
                    TimeUnit.NANOSECONDS);
        }

        /** True once the watchdog has fired - the resource was closed by the deadline, not by the peer or the caller. */
        public boolean expired() {
            return expired;
        }

        /**
         * For a catch block: the exception to surface for {@code failure}. If the deadline is
         * what closed the socket, the "Socket closed" the blocked read threw is replaced by a
         * {@link SocketTimeoutException} that says so; otherwise {@code failure} is returned as is.
         */
        public IOException explain(IOException failure) {
            if (!expired) {
                return failure;
            }
            SocketTimeoutException timeout =
                    new SocketTimeoutException("exchange exceeded its " + deadline.toMillis() + "ms total deadline");
            timeout.initCause(failure);
            return timeout;
        }

        /** Disarms the deadline. Does not close the resource - that stays the owner's job. */
        @Override
        public void close() {
            expiry.cancel(false);
        }
    }
}
