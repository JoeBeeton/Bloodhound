package org.freedonia.bloodhound.common.net;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * {@link IoDeadline} against a real loopback socket: a peer that trickles one byte comfortably
 * inside SO_TIMEOUT, forever, is the case SO_TIMEOUT cannot bound and this class exists for.
 */
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class IoDeadlineTest {

    @Test
    void tricklingPeer_defeatsSoTimeout_butNotTheDeadline() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread trickler = new Thread(() -> {
                try (Socket peer = listener.accept()) {
                    OutputStream out = peer.getOutputStream();
                    while (true) {
                        out.write('x');
                        out.flush();
                        Thread.sleep(50);
                    }
                } catch (Exception ignored) {
                    // the client closing on us is the expected end
                }
            });
            trickler.setDaemon(true);
            trickler.start();

            long start = System.nanoTime();
            IoDeadline.Guard[] guardRef = new IoDeadline.Guard[1];
            IOException failure = assertThrows(IOException.class, () -> {
                try (Socket socket = new Socket();
                        IoDeadline.Guard guard = IoDeadline.closeAfter(socket, Duration.ofMillis(500))) {
                    guardRef[0] = guard;
                    socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), listener.getLocalPort()), 2000);
                    // 400ms per read, a byte arrives every 50ms: this timeout never fires.
                    socket.setSoTimeout(400);
                    SafeHttpGet.readCappedBytes(socket.getInputStream(), 1_000_000);
                }
            });
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;

            assertTrue(elapsedMs < 3000, "read ran for " + elapsedMs + "ms against a 500ms deadline");
            assertTrue(guardRef[0].expired());
            assertFalse(failure instanceof SocketTimeoutException, "SO_TIMEOUT is not what ended this read");
            IOException explained = guardRef[0].explain(failure);
            assertTrue(explained instanceof SocketTimeoutException);
            assertTrue(explained.getMessage().contains("500ms total deadline"), explained.getMessage());
            assertSame(failure, explained.getCause());
        }
    }

    @Test
    void exchangeThatFinishesInTime_isNotDisturbed_andTheGuardIsDisarmed() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread responder = new Thread(() -> {
                try (Socket peer = listener.accept()) {
                    peer.getOutputStream().write("done".getBytes());
                } catch (Exception ignored) {
                }
            });
            responder.setDaemon(true);
            responder.start();

            IoDeadline.Guard guard;
            Socket kept = new Socket();
            try (IoDeadline.Guard g = IoDeadline.closeAfter(kept, Duration.ofMillis(300))) {
                guard = g;
                kept.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), listener.getLocalPort()), 2000);
                assertEquals("done", new String(kept.getInputStream().readNBytes(4)));
            }
            // The guard was closed before its deadline; the socket it was guarding must still be
            // open well after that deadline would have fired.
            Thread.sleep(600);
            assertFalse(guard.expired());
            assertFalse(kept.isClosed());
            IOException unrelated = new IOException("connection reset");
            assertSame(unrelated, guard.explain(unrelated));
            kept.close();
        }
    }
}
