package org.freedonia.bloodhound.worker.modules.tls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.freedonia.bloodhound.worker.modules.tls.PostQuantumKeyExchangeProbe.Result;
import org.freedonia.bloodhound.worker.modules.tls.PostQuantumKeyExchangeProbe.Status;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Parser tests over hand-built server replies, plus real loopback TCP servers (same approach as
 * SmbRpcConfirmationProbeTest) to prove the byte cap and the deadline hold against a hostile peer.
 */
class PostQuantumKeyExchangeProbeTest {

    private static final byte[] SESSION_ID = new byte[32];

    // ---- reply builders ----

    private static void u16(ByteArrayOutputStream out, int v) {
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static byte[] extension(int type, byte[] body) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        u16(out, type);
        u16(out, body.length);
        out.writeBytes(body);
        return out.toByteArray();
    }

    private static byte[] u16Bytes(int v) {
        return new byte[] {(byte) (v >>> 8), (byte) v};
    }

    private static byte[] serverHelloBody(byte[] random, int cipherSuite, byte[]... extensions) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, 0x0303);
        body.writeBytes(random);
        body.write(SESSION_ID.length);
        body.writeBytes(SESSION_ID);
        u16(body, cipherSuite);
        body.write(0);
        ByteArrayOutputStream ext = new ByteArrayOutputStream();
        for (byte[] e : extensions) {
            ext.writeBytes(e);
        }
        u16(body, ext.size());
        body.writeBytes(ext.toByteArray());
        return body.toByteArray();
    }

    private static byte[] handshake(int type, byte[] body) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(type);
        out.write((body.length >>> 16) & 0xFF);
        u16(out, body.length & 0xFFFF);
        out.writeBytes(body);
        return out.toByteArray();
    }

    private static byte[] record(int type, byte[] payload) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(type);
        u16(out, 0x0303);
        u16(out, payload.length);
        out.writeBytes(payload);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            out.writeBytes(p);
        }
        return out.toByteArray();
    }

    private static byte[] hrrMessage(int group) {
        return handshake(2, serverHelloBody(
                PostQuantumKeyExchangeProbe.HELLO_RETRY_REQUEST_RANDOM,
                0x1301,
                extension(43, u16Bytes(0x0304)),
                extension(51, u16Bytes(group))));
    }

    private static byte[] hrr(int group) {
        return record(22, hrrMessage(group));
    }

    private static byte[] alert(int level, int description) {
        return record(21, new byte[] {(byte) level, (byte) description});
    }

    private static final byte[] CCS = record(20, new byte[] {1});

    // ---- parser ----

    @ParameterizedTest
    @CsvSource({"0x11EC, X25519MLKEM768", "0x11EB, SecP256r1MLKEM768", "0x11ED, SecP384r1MLKEM1024"})
    void helloRetryRequest_forEachOfferedGroup_supported(String hex, String name) {
        Result result = PostQuantumKeyExchangeProbe.parse(hrr(Integer.decode(hex)));
        assertThat(result.status()).isEqualTo(Status.SUPPORTED);
        assertThat(result.group()).isEqualTo(name);
    }

    @ParameterizedTest
    @ValueSource(ints = {0x001D, 0x0017, 0x6399, 0x0000, 0xFFFF})
    void helloRetryRequest_selectingAnUnofferedGroup_unknown(int group) {
        Result result = PostQuantumKeyExchangeProbe.parse(hrr(group));
        assertThat(result.status()).isEqualTo(Status.UNKNOWN);
        assertThat(result.group()).isNull();
    }

    @Test
    void helloRetryRequest_followedByChangeCipherSpec_supported() {
        assertThat(PostQuantumKeyExchangeProbe.parse(concat(hrr(0x11EC), CCS)).status()).isEqualTo(Status.SUPPORTED);
    }

    @Test
    void changeCipherSpecBeforeHelloRetryRequest_skipped() {
        assertThat(PostQuantumKeyExchangeProbe.parse(concat(CCS, hrr(0x11EC))).status()).isEqualTo(Status.SUPPORTED);
    }

    @Test
    void twoChangeCipherSpecs_unknown() {
        assertThat(PostQuantumKeyExchangeProbe.parse(concat(CCS, CCS, hrr(0x11EC))).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void helloRetryRequestFragmentedAcrossRecords_supported() {
        byte[] message = hrrMessage(0x11EB);
        byte[] fragmented = concat(
                record(22, Arrays.copyOfRange(message, 0, 3)),
                record(22, Arrays.copyOfRange(message, 3, 40)),
                record(22, Arrays.copyOfRange(message, 40, message.length)));
        Result result = PostQuantumKeyExchangeProbe.parse(fragmented);
        assertThat(result.status()).isEqualTo(Status.SUPPORTED);
        assertThat(result.group()).isEqualTo("SecP256r1MLKEM768");
    }

    @Test
    void plainTls13ServerHello_notAHelloRetryRequest_unknown() {
        byte[] random = new byte[32];
        random[0] = 1;
        byte[] keyShare = concat(u16Bytes(0x11EC), u16Bytes(4), new byte[] {1, 2, 3, 4});
        byte[] reply = record(22, handshake(2, serverHelloBody(
                random, 0x1301, extension(43, u16Bytes(0x0304)), extension(51, keyShare))));
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void tls12ServerHello_withoutSupportedVersions_unknown() {
        byte[] random = new byte[32];
        byte[] reply = record(22, handshake(2, serverHelloBody(random, 0xC02F, extension(0xFF01, new byte[] {0}))));
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void tls12ServerHello_withNoExtensionsAtAll_unknown() {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, 0x0303);
        body.writeBytes(new byte[32]);
        body.write(0);
        u16(body, 0xC02F);
        body.write(0);
        assertThat(PostQuantumKeyExchangeProbe.parse(record(22, handshake(2, body.toByteArray()))).status())
                .isEqualTo(Status.UNKNOWN);
    }

    @Test
    void helloRetryRequest_withUnofferedCipherSuite_unknown() {
        byte[] reply = record(22, handshake(2, serverHelloBody(
                PostQuantumKeyExchangeProbe.HELLO_RETRY_REQUEST_RANDOM,
                0x1304,
                extension(43, u16Bytes(0x0304)),
                extension(51, u16Bytes(0x11EC)))));
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void helloRetryRequest_withoutKeyShare_unknown() {
        byte[] reply = record(22, handshake(2, serverHelloBody(
                PostQuantumKeyExchangeProbe.HELLO_RETRY_REQUEST_RANDOM,
                0x1301,
                extension(43, u16Bytes(0x0304)),
                extension(44, concat(u16Bytes(2), new byte[] {9, 9})))));
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void helloRetryRequest_withDuplicateKeyShare_unknown() {
        byte[] reply = record(22, handshake(2, serverHelloBody(
                PostQuantumKeyExchangeProbe.HELLO_RETRY_REQUEST_RANDOM,
                0x1301,
                extension(43, u16Bytes(0x0304)),
                extension(51, u16Bytes(0x11EC)),
                extension(51, u16Bytes(0x11EC)))));
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void helloRetryRequest_selectingTls12InSupportedVersions_unknown() {
        byte[] reply = record(22, handshake(2, serverHelloBody(
                PostQuantumKeyExchangeProbe.HELLO_RETRY_REQUEST_RANDOM,
                0x1301,
                extension(43, u16Bytes(0x0303)),
                extension(51, u16Bytes(0x11EC)))));
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void firstHandshakeMessageNotServerHello_unknown() {
        assertThat(PostQuantumKeyExchangeProbe.parse(record(22, handshake(11, new byte[10]))).status())
                .isEqualTo(Status.UNKNOWN);
    }

    @ParameterizedTest
    @CsvSource({"2, 40, handshake_failure (40)", "2, 71, insufficient_security (71)", "1, 40, handshake_failure (40)"})
    void noSharedGroupAlerts_notSupported(int level, int description, String name) {
        Result result = PostQuantumKeyExchangeProbe.parse(alert(level, description));
        assertThat(result.status()).isEqualTo(Status.NOT_SUPPORTED);
        assertThat(result.alert()).isEqualTo(name);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 10, 20, 47, 50, 70, 80, 86, 109, 112, 255})
    void otherAlerts_unknownButRecorded(int description) {
        Result result = PostQuantumKeyExchangeProbe.parse(alert(2, description));
        assertThat(result.status()).isEqualTo(Status.UNKNOWN);
        assertThat(result.alert()).endsWith("(" + description + ")");
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 3, 255})
    void alertWithInvalidLevel_unknown(int level) {
        assertThat(PostQuantumKeyExchangeProbe.parse(alert(level, 40)).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void alertRecordOfWrongLength_unknown() {
        assertThat(PostQuantumKeyExchangeProbe.parse(record(21, new byte[] {2, 40, 0})).status())
                .isEqualTo(Status.UNKNOWN);
        assertThat(PostQuantumKeyExchangeProbe.parse(record(21, new byte[] {2})).status())
                .isEqualTo(Status.UNKNOWN);
    }

    @Test
    void alertAfterAPartialHandshakeMessage_unknown() {
        byte[] message = hrrMessage(0x11EC);
        byte[] reply = concat(record(22, Arrays.copyOfRange(message, 0, 10)), alert(2, 40));
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void truncatedAtEveryLength_unknownAndNeverThrows() {
        for (byte[] full : new byte[][] {hrr(0x11EC), alert(2, 40), concat(CCS, hrr(0x11ED))}) {
            for (int i = 0; i < full.length; i++) {
                byte[] truncated = Arrays.copyOf(full, i);
                assertThat(PostQuantumKeyExchangeProbe.classify(truncated, i))
                        .as("prefix of length %d must ask for more data", i)
                        .isNull();
                assertThat(PostQuantumKeyExchangeProbe.parse(truncated).status()).isEqualTo(Status.UNKNOWN);
            }
            assertThat(PostQuantumKeyExchangeProbe.parse(full).status()).isNotEqualTo(Status.UNKNOWN);
        }
    }

    @Test
    void oversizedRecordLength_unknown() {
        byte[] reply = hrr(0x11EC);
        reply[3] = (byte) 0xFF;
        reply[4] = (byte) 0xFF;
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
        assertThat(PostQuantumKeyExchangeProbe.parse(new byte[] {22, 3, 3, 0x40, 0x01}).status())
                .isEqualTo(Status.UNKNOWN);
        assertThat(PostQuantumKeyExchangeProbe.classify(new byte[] {22, 3, 3, 0x40, 0x01}, 5))
                .as("16385 is over the TLS plaintext limit: rejected without waiting for it")
                .isNotNull();
    }

    @Test
    void zeroLengthRecord_unknown() {
        assertThat(PostQuantumKeyExchangeProbe.parse(new byte[] {22, 3, 3, 0, 0}).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void oversizedHandshakeLength_rejectedWithoutWaiting() {
        byte[] reply = record(22, new byte[] {2, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0, 0});
        Result result = PostQuantumKeyExchangeProbe.classify(reply, reply.length);
        assertThat(result).isNotNull();
        assertThat(result.status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void handshakeLengthShorterThanAServerHello_unknown() {
        byte[] message = hrrMessage(0x11EC);
        byte[] shortened = Arrays.copyOf(message, 20);
        shortened[1] = 0;
        shortened[2] = 0;
        shortened[3] = 16;
        assertThat(PostQuantumKeyExchangeProbe.parse(record(22, shortened)).status()).isEqualTo(Status.UNKNOWN);
    }

    @ParameterizedTest
    @ValueSource(ints = {33, 100, 255})
    void oversizedSessionIdLength_unknown(int length) {
        byte[] reply = hrr(0x11EC);
        reply[5 + 4 + 2 + 32] = (byte) length; // record hdr, handshake hdr, legacy_version, random
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void oversizedExtensionsBlockLength_unknown() {
        byte[] reply = hrr(0x11EC);
        int extensionsLengthAt = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 1;
        reply[extensionsLengthAt] = (byte) 0xFF;
        reply[extensionsLengthAt + 1] = (byte) 0xFF;
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void oversizedSingleExtensionLength_unknown() {
        byte[] reply = hrr(0x11EC);
        int firstExtensionLengthAt = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2 + 2;
        reply[firstExtensionLengthAt] = (byte) 0xFF;
        reply[firstExtensionLengthAt + 1] = (byte) 0xF0;
        assertThat(PostQuantumKeyExchangeProbe.parse(reply).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void emptyAndNullInput_unknown() {
        assertThat(PostQuantumKeyExchangeProbe.parse(new byte[0]).status()).isEqualTo(Status.UNKNOWN);
        assertThat(PostQuantumKeyExchangeProbe.parse(null).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void inputOverTheByteCap_unknown() {
        byte[] big = Arrays.copyOf(hrr(0x11EC), PostQuantumKeyExchangeProbe.MAX_RESPONSE_BYTES + 1);
        assertThat(PostQuantumKeyExchangeProbe.parse(big).status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    void nonTlsGarbage_unknown() {
        assertThat(PostQuantumKeyExchangeProbe.parse(
                                "HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(StandardCharsets.US_ASCII))
                        .status())
                .isEqualTo(Status.UNKNOWN);
        assertThat(PostQuantumKeyExchangeProbe.parse(new byte[] {(byte) 0x80, 0x2e, 0x02, 0x00, 0x00, 0x00})
                        .status())
                .as("SSLv2-style header")
                .isEqualTo(Status.UNKNOWN);
        assertThat(PostQuantumKeyExchangeProbe.parse(record(23, new byte[] {1, 2, 3})).status())
                .as("application_data before any handshake")
                .isEqualTo(Status.UNKNOWN);
    }

    @Test
    void randomGarbage_neverThrowsAndNeverClaimsAnAnswer() {
        Random random = new Random(42);
        for (int i = 0; i < 5000; i++) {
            byte[] data = new byte[random.nextInt(300)];
            random.nextBytes(data);
            if (data.length > 0 && random.nextBoolean()) {
                data[0] = 22;
            }
            if (data.length > 2) {
                data[1] = 3;
                data[2] = 3;
            }
            byte[] input = data;
            assertThatCode(() -> PostQuantumKeyExchangeProbe.classify(input, input.length)).doesNotThrowAnyException();
            assertThat(PostQuantumKeyExchangeProbe.parse(input).status()).isEqualTo(Status.UNKNOWN);
        }
    }

    /** Every single-byte mutation of a valid HRR: the parser must never throw, whatever it decides. */
    @Test
    void everySingleByteMutationOfAValidReply_neverThrows() {
        byte[] valid = concat(hrr(0x11EC), CCS);
        for (int i = 0; i < valid.length; i++) {
            for (int v = 0; v < 256; v++) {
                byte[] mutated = valid.clone();
                mutated[i] = (byte) v;
                assertThatCode(() -> PostQuantumKeyExchangeProbe.classify(mutated, mutated.length))
                        .doesNotThrowAnyException();
            }
        }
    }

    // ---- ClientHello ----

    @Test
    void clientHello_offersOnlyTheHybridGroupsAndAnEmptyKeyShare() {
        byte[] hello = PostQuantumKeyExchangeProbe.clientHello("www.example.com");
        assertThat(hello[0]).isEqualTo((byte) 22);
        int recordLength = ((hello[3] & 0xFF) << 8) | (hello[4] & 0xFF);
        assertThat(recordLength).isEqualTo(hello.length - 5);
        assertThat(hello[5]).as("client_hello").isEqualTo((byte) 1);
        int handshakeLength = ((hello[6] & 0xFF) << 16) | ((hello[7] & 0xFF) << 8) | (hello[8] & 0xFF);
        assertThat(handshakeLength).isEqualTo(hello.length - 9);

        assertThat(indexOf(hello, extension(10, new byte[] {0, 6, 0x11, (byte) 0xEC, 0x11, (byte) 0xEB, 0x11, (byte) 0xED})))
                .isPositive();
        assertThat(indexOf(hello, extension(51, new byte[] {0, 0}))).isPositive();
        assertThat(indexOf(hello, extension(43, new byte[] {2, 3, 4}))).isPositive();
        assertThat(indexOf(hello, "www.example.com".getBytes(StandardCharsets.US_ASCII))).isPositive();
        assertThat(indexOf(hello, new byte[] {0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03})).isPositive();
    }

    @Test
    void clientHello_randomAndSessionIdDifferEachTime() {
        byte[] a = PostQuantumKeyExchangeProbe.clientHello("example.com");
        byte[] b = PostQuantumKeyExchangeProbe.clientHello("example.com");
        assertThat(Arrays.copyOfRange(a, 11, 43)).isNotEqualTo(Arrays.copyOfRange(b, 11, 43));
        assertThat(a[43]).as("legacy_session_id length").isEqualTo((byte) 32);
    }

    @Test
    void sniName_rejectsIpLiteralsAndInvalidNames_stripsATrailingDot() {
        assertThat(PostQuantumKeyExchangeProbe.sniName("www.example.com")).isEqualTo("www.example.com");
        assertThat(PostQuantumKeyExchangeProbe.sniName("www.example.com.")).isEqualTo("www.example.com");
        for (String bad : java.util.Arrays.asList(
                null, "", ".", "192.0.2.1", "2001:db8::1", "[2001:db8::1]", "bad name", "a\r\nb.example.com",
                "a..example.com", ".example.com", "caf\u00e9.example.com", "x".repeat(254))) {
            assertThat(PostQuantumKeyExchangeProbe.sniName(bad)).as(String.valueOf(bad)).isNull();
        }
    }

    @Test
    void clientHello_refusesToBuildWithoutAValidSniName() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> PostQuantumKeyExchangeProbe.clientHello("192.0.2.1"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void controlClientHello_differsOnlyInSupportedGroups() {
        byte[] control = PostQuantumKeyExchangeProbe.clientHello("example.com", PostQuantumKeyExchangeProbe.CONTROL_GROUPS);
        byte[] pq = PostQuantumKeyExchangeProbe.clientHello("example.com");
        assertThat(indexOf(control, extension(10, new byte[] {0, 4, 0, 0x1D, 0, 0x17}))).isPositive();
        assertThat(indexOf(control, extension(51, new byte[] {0, 0}))).isPositive();
        assertThat(control).hasSize(pq.length - 2);
        // Everything after the random and session id is identical apart from the groups and the
        // extensions-length field that covers them.
        int extensionsLengthAt = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 6 + 2;
        byte[] pqWithoutGroups = concat(
                Arrays.copyOfRange(pq, extensionsLengthAt + 2, indexOf(pq, extension(10, new byte[] {0, 6, 0x11, (byte) 0xEC, 0x11, (byte) 0xEB, 0x11, (byte) 0xED}))),
                Arrays.copyOfRange(pq, indexOf(pq, extension(51, new byte[] {0, 0})), pq.length));
        byte[] controlWithoutGroups = concat(
                Arrays.copyOfRange(control, extensionsLengthAt + 2, indexOf(control, extension(10, new byte[] {0, 4, 0, 0x1D, 0, 0x17}))),
                Arrays.copyOfRange(control, indexOf(control, extension(51, new byte[] {0, 0})), control.length));
        assertThat(controlWithoutGroups).isEqualTo(pqWithoutGroups);
    }

    @Test
    void parseWithControlGroups_hrrSelectingAClassicalGroupIsAHit_aHybridOneIsNot() {
        Result x25519 = PostQuantumKeyExchangeProbe.parse(hrr(0x001D), PostQuantumKeyExchangeProbe.CONTROL_GROUPS);
        assertThat(x25519.status()).isEqualTo(Status.SUPPORTED);
        assertThat(x25519.group()).isEqualTo("x25519");
        assertThat(PostQuantumKeyExchangeProbe.parse(hrr(0x0017), PostQuantumKeyExchangeProbe.CONTROL_GROUPS).group())
                .isEqualTo("secp256r1");
        assertThat(PostQuantumKeyExchangeProbe.parse(hrr(0x11EC), PostQuantumKeyExchangeProbe.CONTROL_GROUPS).status())
                .isEqualTo(Status.UNKNOWN);
        assertThat(PostQuantumKeyExchangeProbe.parse(hrr(0x001D)).status())
                .as("and a classical group is never a hit for the hybrid offer")
                .isEqualTo(Status.UNKNOWN);
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    // ---- loopback servers ----

    private interface FakeServerBehavior {
        /** hello: the ClientHello this connection sent; control: whether it offered the classical control groups. */
        void run(Socket client, byte[] hello, boolean control) throws Exception;
    }

    private static final byte[] CONTROL_GROUPS_EXTENSION = extension(10, new byte[] {0, 4, 0, 0x1D, 0, 0x17});

    /** Accepts any number of connections; counts them. */
    private static AtomicInteger startFakeServer(ServerSocket serverSocket, FakeServerBehavior behavior) {
        AtomicInteger connections = new AtomicInteger();
        Thread acceptor = new Thread(() -> {
            while (!serverSocket.isClosed()) {
                try {
                    Socket client = serverSocket.accept();
                    connections.incrementAndGet();
                    Thread handler = new Thread(() -> {
                        try (client) {
                            byte[] hello = readClientHello(client);
                            behavior.run(client, hello, indexOf(hello, CONTROL_GROUPS_EXTENSION) > 0);
                        } catch (Exception ignored) {
                            // test over, or the probe hung up
                        }
                    });
                    handler.setDaemon(true);
                    handler.start();
                } catch (IOException e) {
                    return;
                }
            }
        });
        acceptor.setDaemon(true);
        acceptor.start();
        return connections;
    }

    private static byte[] readClientHello(Socket client) throws IOException {
        InputStream in = client.getInputStream();
        byte[] header = in.readNBytes(5);
        int length = ((header[3] & 0xFF) << 8) | (header[4] & 0xFF);
        return concat(header, in.readNBytes(length));
    }

    private static void reply(Socket client, byte[] bytes) throws IOException {
        client.getOutputStream().write(bytes);
        client.getOutputStream().flush();
        client.getInputStream().read(); // hold the connection open until the probe hangs up
    }

    private static Result probeLoopback(ServerSocket server, Duration deadline, int socketTimeoutMs) throws IOException {
        return PostQuantumKeyExchangeProbe.probe(
                InetAddress.getByName("127.0.0.1"), server.getLocalPort(), "www.example.com", deadline, socketTimeoutMs);
    }

    /** Lets a connection the probe may have opened reach accept() before the count is read. */
    private static int settledCount(AtomicInteger connections) throws InterruptedException {
        Thread.sleep(300);
        return connections.get();
    }

    @Test
    @Timeout(20)
    void loopback_cannedHelloRetryRequest_supported_controlNeverRuns() throws Exception {
        CompletableFuture<byte[]> received = new CompletableFuture<>();
        try (ServerSocket server = new ServerSocket(0)) {
            AtomicInteger connections = startFakeServer(server, (client, hello, control) -> {
                received.complete(hello);
                reply(client, concat(hrr(0x11EC), CCS));
            });
            Result result = probeLoopback(server, Duration.ofSeconds(10), 5000);
            assertThat(result.status()).isEqualTo(Status.SUPPORTED);
            assertThat(result.group()).isEqualTo("X25519MLKEM768");
            byte[] hello = received.get(5, TimeUnit.SECONDS);
            assertThat(hello[0]).isEqualTo((byte) 22);
            assertThat(indexOf(hello, "www.example.com".getBytes(StandardCharsets.US_ASCII))).isPositive();
            assertThat(settledCount(connections)).isEqualTo(1);
        }
    }

    @Test
    @Timeout(20)
    void loopback_pqAlertThenControlHelloRetryRequest_notSupported() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            AtomicInteger connections = startFakeServer(server, (client, hello, control) ->
                    reply(client, control ? hrr(0x001D) : alert(2, 40)));
            Result result = probeLoopback(server, Duration.ofSeconds(10), 5000);
            assertThat(result.status()).isEqualTo(Status.NOT_SUPPORTED);
            assertThat(result.alert()).isEqualTo("handshake_failure (40)");
            assertThat(result.detail()).contains("x25519");
            assertThat(settledCount(connections)).isEqualTo(2);
        }
    }

    @Test
    @Timeout(20)
    void loopback_insufficientSecurityThenControlSecp256r1_notSupported() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            startFakeServer(server, (client, hello, control) -> reply(client, control ? hrr(0x0017) : alert(2, 71)));
            Result result = probeLoopback(server, Duration.ofSeconds(10), 5000);
            assertThat(result.status()).isEqualTo(Status.NOT_SUPPORTED);
            assertThat(result.alert()).isEqualTo("insufficient_security (71)");
        }
    }

    /** The server rejects this ClientHello shape whatever groups it offers: not evidence about PQ. */
    @Test
    @Timeout(20)
    void loopback_pqAlertThenControlAlert_unknown() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            AtomicInteger connections = startFakeServer(server, (client, hello, control) -> reply(client, alert(2, 40)));
            Result result = probeLoopback(server, Duration.ofSeconds(10), 5000);
            assertThat(result.status()).isEqualTo(Status.UNKNOWN);
            assertThat(result.detail()).contains("control failed").contains("handshake_failure (40)");
            assertThat(settledCount(connections)).isEqualTo(2);
        }
    }

    @Test
    @Timeout(20)
    void loopback_pqAlertThenControlTimesOut_unknown() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            startFakeServer(server, (client, hello, control) -> {
                if (control) {
                    Thread.sleep(30_000);
                } else {
                    reply(client, alert(2, 40));
                }
            });
            long start = System.nanoTime();
            Result result = probeLoopback(server, Duration.ofMillis(1500), 60_000);
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            assertThat(result.status()).isEqualTo(Status.UNKNOWN);
            assertThat(result.detail()).contains("control failed").contains("deadline exceeded");
            assertThat(elapsedMs).isLessThan(8000);
        }
    }

    @Test
    @Timeout(20)
    void loopback_pqAlertThenControlFullServerHelloOrHybridGroup_unknown() throws Exception {
        byte[] random = new byte[32];
        random[0] = 1;
        byte[] fullServerHello = record(22, handshake(2, serverHelloBody(
                random,
                0x1301,
                extension(43, u16Bytes(0x0304)),
                extension(51, concat(u16Bytes(0x001D), u16Bytes(32), new byte[32])))));
        for (byte[] controlReply : new byte[][] {fullServerHello, hrr(0x11EC), new byte[0]}) {
            try (ServerSocket server = new ServerSocket(0)) {
                startFakeServer(server, (client, hello, control) -> reply(client, control ? controlReply : alert(2, 40)));
                assertThat(probeLoopback(server, Duration.ofSeconds(2), 1000).status()).isEqualTo(Status.UNKNOWN);
            }
        }
    }

    @Test
    @Timeout(20)
    void loopback_otherAlert_unknown_controlNeverRuns() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            AtomicInteger connections = startFakeServer(server, (client, hello, control) -> reply(client, alert(2, 70)));
            Result result = probeLoopback(server, Duration.ofSeconds(10), 5000);
            assertThat(result.status()).isEqualTo(Status.UNKNOWN);
            assertThat(result.alert()).isEqualTo("protocol_version (70)");
            assertThat(settledCount(connections)).isEqualTo(1);
        }
    }

    @Test
    @Timeout(20)
    void loopback_replyDribbledOneByteAtATime_stillParsed() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            startFakeServer(server, (client, hello, control) -> {
                client.setTcpNoDelay(true);
                OutputStream out = client.getOutputStream();
                for (byte b : hrr(0x11ED)) {
                    out.write(b);
                    out.flush();
                }
                client.getInputStream().read();
            });
            Result result = probeLoopback(server, Duration.ofSeconds(10), 5000);
            assertThat(result.status()).isEqualTo(Status.SUPPORTED);
            assertThat(result.group()).isEqualTo("SecP384r1MLKEM1024");
        }
    }

    @Test
    @Timeout(20)
    void loopback_immediateClose_unknown_controlNeverRuns() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            AtomicInteger connections = startFakeServer(server, (client, hello, control) -> {});
            assertThat(probeLoopback(server, Duration.ofSeconds(10), 5000).status()).isEqualTo(Status.UNKNOWN);
            assertThat(settledCount(connections)).isEqualTo(1);
        }
    }

    @Test
    @Timeout(20)
    void loopback_nothingListening_unknown() throws Exception {
        int port;
        try (ServerSocket server = new ServerSocket(0)) {
            port = server.getLocalPort();
        }
        Result result = PostQuantumKeyExchangeProbe.probe(
                InetAddress.getByName("127.0.0.1"), port, "example.com", Duration.ofSeconds(5), 2000);
        assertThat(result.status()).isEqualTo(Status.UNKNOWN);
    }

    @Test
    @Timeout(20)
    void loopback_noUsableSniName_unknownWithoutConnecting() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            AtomicInteger connections = startFakeServer(server, (client, hello, control) -> reply(client, hrr(0x11EC)));
            for (String name : java.util.Arrays.asList("192.0.2.1", "bad name", null, "")) {
                Result result = PostQuantumKeyExchangeProbe.probe(
                        InetAddress.getByName("127.0.0.1"), server.getLocalPort(), name, Duration.ofSeconds(5), 2000);
                assertThat(result.status()).as(String.valueOf(name)).isEqualTo(Status.UNKNOWN);
                assertThat(result.detail()).contains("SNI");
            }
            assertThat(settledCount(connections)).isZero();
        }
        assertThat(new PostQuantumKeyExchangeProbe().probe("192.0.2.1").detail()).contains("SNI");
    }

    /** SO_TIMEOUT is set far beyond the deadline, so only the deadline can end this. */
    @Test
    @Timeout(20)
    void loopback_serverNeverAnswers_deadlineEndsIt() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            startFakeServer(server, (client, hello, control) -> Thread.sleep(30_000));
            long start = System.nanoTime();
            Result result = probeLoopback(server, Duration.ofMillis(1500), 60_000);
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            assertThat(result.status()).isEqualTo(Status.UNKNOWN);
            assertThat(result.detail()).isEqualTo("deadline exceeded");
            assertThat(elapsedMs).isLessThan(6000);
        }
    }

    /** A byte every 100ms keeps resetting SO_TIMEOUT; the total deadline still ends it. */
    @Test
    @Timeout(20)
    void loopback_serverTricklesForever_deadlineEndsIt() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            startFakeServer(server, (client, hello, control) -> {
                client.setTcpNoDelay(true);
                OutputStream out = client.getOutputStream();
                // A record that claims 3000 bytes of handshake, then one byte at a time.
                out.write(new byte[] {22, 3, 3, 0x0B, (byte) 0xB8, 2, 0, 0x0B, (byte) 0xB4});
                out.flush();
                while (true) {
                    out.write(0);
                    out.flush();
                    Thread.sleep(100);
                }
            });
            long start = System.nanoTime();
            Result result = probeLoopback(server, Duration.ofMillis(1500), 1000);
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            assertThat(result.status()).isEqualTo(Status.UNKNOWN);
            assertThat(result.detail()).isEqualTo("deadline exceeded");
            assertThat(elapsedMs).isLessThan(6000);
        }
    }

    /**
     * A server that streams valid-looking handshake fragments forever: the probe must stop at the
     * byte cap, long before the deadline, and hang up.
     */
    @Test
    @Timeout(20)
    void loopback_serverStreamsForever_byteCapEndsIt() throws Exception {
        AtomicLong bytesSent = new AtomicLong();
        CompletableFuture<Void> serverDone = new CompletableFuture<>();
        try (ServerSocket server = new ServerSocket(0)) {
            startFakeServer(server, (client, hello, control) -> {
                try {
                    OutputStream out = client.getOutputStream();
                    // First fragment: a ServerHello header claiming 3000 bytes, then 1-byte fragments.
                    byte[] first = record(22, new byte[] {2, 0, 0x0B, (byte) 0xB8});
                    out.write(first);
                    bytesSent.addAndGet(first.length);
                    byte[] fragment = record(22, new byte[] {0});
                    while (true) {
                        out.write(fragment);
                        bytesSent.addAndGet(fragment.length);
                    }
                } finally {
                    serverDone.complete(null);
                }
            });
            long start = System.nanoTime();
            Result result = probeLoopback(server, Duration.ofSeconds(15), 5000);
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            assertThat(result.status()).isEqualTo(Status.UNKNOWN);
            assertThat(result.detail()).contains("exceeded " + PostQuantumKeyExchangeProbe.MAX_RESPONSE_BYTES);
            assertThat(elapsedMs).isLessThan(5000);
            // The probe hung up, so the server's writes eventually fail.
            serverDone.get(10, TimeUnit.SECONDS);
            assertThat(bytesSent.get()).isGreaterThanOrEqualTo(PostQuantumKeyExchangeProbe.MAX_RESPONSE_BYTES);
        }
    }

    @Test
    @Timeout(20)
    void publicEntryPoint_refusesLoopbackAddresses() {
        Result result = new PostQuantumKeyExchangeProbe().probe("localhost");
        assertThat(result.status()).isEqualTo(Status.UNKNOWN);
        assertThat(result.detail()).contains("safe address");
    }
}
