package org.freedonia.bloodhound.worker.modules.tls;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.freedonia.bloodhound.common.net.IoDeadline;
import org.freedonia.bloodhound.common.net.SafeAddressValidator;

/**
 * Asks a TLS 1.3 server whether it accepts a hybrid post-quantum key-exchange group, for
 * TLS_NO_POST_QUANTUM_KEY_EXCHANGE. The JDK's JSSE cannot offer ML-KEM groups, so this writes one
 * ClientHello by hand and reads only the server's first reply - no key material is generated or
 * processed.
 *
 * <p>The ClientHello offers only the three hybrid groups in supported_groups and an empty
 * key_share vector, which RFC 8446 4.2.8 allows as a way to ask the server to pick a group. A
 * server that supports one of them answers with a HelloRetryRequest naming it (SUPPORTED); a server
 * that shares no group with the client must abort with handshake_failure or insufficient_security
 * (RFC 8446 4.1.1). Anything else is UNKNOWN and must not be read as either answer.
 *
 * <p>Many servers refuse the hybrid offer less politely: they send some other fatal alert (e.g.
 * unexpected_message), or close or reset the TCP connection with no alert at all (common for
 * cloud load balancers), or send a lone warning-level close_notify and then end the connection
 * (seen from load balancers in production). Those also count as a refusal, but as weaker
 * evidence. Every other warning-level alert, and a close_notify that is not alone or after which
 * the connection stays open, is not a refusal.
 *
 * <p>A server or WAF may also refuse because it dislikes this unusual ClientHello rather than
 * because it lacks the groups. So a refusal of the hybrid offer is only reported as NOT_SUPPORTED
 * after a control: the identical ClientHello offering only classical groups (x25519, secp256r1)
 * must get a HelloRetryRequest selecting one of them. Any other control outcome makes the result
 * UNKNOWN. For the weaker refusals (anything but handshake_failure / insufficient_security) the
 * hybrid offer is then sent once more and must be refused again, so one dropped connection is not
 * enough; a HelloRetryRequest on that retry is SUPPORTED, anything else UNKNOWN. That is at most
 * three connections per host, made one after another. Silence until the deadline is never a
 * refusal: a packet filter or a slow host looks the same. A name that cannot be sent as SNI is not
 * probed at all (UNKNOWN): the answer would describe the server's default virtual host, not this
 * host.
 *
 * <p>The server is treated as hostile: at most {@link #MAX_RESPONSE_BYTES} are read, the whole
 * exchange is bounded by an {@link IoDeadline}, every length field is checked against the bytes
 * actually present, and any failure becomes UNKNOWN.
 */
public final class PostQuantumKeyExchangeProbe {

    public enum Status {
        SUPPORTED,
        NOT_SUPPORTED,
        UNKNOWN
    }

    /**
     * group: the hybrid group the server picked (SUPPORTED only). alert: how the hybrid offer was
     * refused, from a fixed vocabulary - an alert name and number such as "handshake_failure (40)"
     * (unlisted numbers as "alert (N)"), or {@link #CLOSED_WITHOUT_ALERT}, {@link
     * #RESET_WITHOUT_ALERT}, {@link #CLOSE_NOTIFY_THEN_CLOSED}, {@link #CLOSE_NOTIFY_THEN_RESET}; two different refusals are joined with ", then ". Set for
     * NOT_SUPPORTED, and for UNKNOWN when an alert or refusal came back but did not settle the
     * answer. Never contains server-supplied text. detail: a short reason, for logs.
     */
    public record Result(Status status, String group, String alert, String detail) {
        static Result unknown(String detail) {
            return new Result(Status.UNKNOWN, null, null, detail);
        }
    }

    /** IANA TLS Supported Groups codepoints, in the order they are offered. */
    static final Map<Integer, String> OFFERED_GROUPS = orderedGroups();

    private static Map<Integer, String> orderedGroups() {
        Map<Integer, String> groups = new LinkedHashMap<>();
        groups.put(0x11EC, "X25519MLKEM768");
        groups.put(0x11EB, "SecP256r1MLKEM768");
        groups.put(0x11ED, "SecP384r1MLKEM1024");
        return java.util.Collections.unmodifiableMap(groups);
    }

    /** Evidence strings for a refusal without any TLS alert. */
    static final String CLOSED_WITHOUT_ALERT = "connection closed without an alert";

    static final String RESET_WITHOUT_ALERT = "connection reset without an alert";

    static final String CLOSE_NOTIFY_THEN_CLOSED = "close_notify (0), then connection closed";

    static final String CLOSE_NOTIFY_THEN_RESET = "close_notify (0), then connection reset";

    /** How the server refused a ClientHello outright. */
    enum Refusal {
        /** handshake_failure or insufficient_security: RFC 8446's own "no group in common" answer. */
        NO_SHARED_GROUP,
        /** Any other alert sent at level fatal (2). */
        OTHER_FATAL_ALERT,
        /** End of stream before a single reply byte. */
        CLOSED,
        /** TCP reset before a single reply byte. */
        RESET,
        /**
         * The whole reply was one warning-level close_notify record, followed by end of stream or a
         * reset with no further byte.
         */
        CLOSE_NOTIFY_THEN_CLOSED
    }

    /**
     * One connection's outcome. refusal is set only when the server refused the ClientHello
     * outright; result.alert() then holds the evidence string. awaitingClose: the reply so far is
     * exactly one warning-level close_notify record - not a refusal by itself, only if the stream
     * then ends (see {@link #readReply}).
     */
    record Attempt(Result result, Refusal refusal, boolean awaitingClose) {
        Attempt(Result result, Refusal refusal) {
            this(result, refusal, false);
        }

        static Attempt of(Result result) {
            return new Attempt(result, null);
        }

        static Attempt unknown(String detail) {
            return of(Result.unknown(detail));
        }

        boolean refused() {
            return refusal != null;
        }

        /** A refusal other than the RFC's no-shared-group alerts: needs a second refusal to count. */
        boolean weakRefusal() {
            return refusal != null && refusal != Refusal.NO_SHARED_GROUP;
        }
    }

    public static final List<String> OFFERED_GROUP_NAMES = List.copyOf(OFFERED_GROUPS.values());

    /** The control offer: classical groups every TLS 1.3 server must be able to pick from. */
    static final Map<Integer, String> CONTROL_GROUPS = controlGroups();

    private static Map<Integer, String> controlGroups() {
        Map<Integer, String> groups = new LinkedHashMap<>();
        groups.put(0x001D, "x25519");
        groups.put(0x0017, "secp256r1");
        return java.util.Collections.unmodifiableMap(groups);
    }

    /** SHA-256("HelloRetryRequest"), the fixed ServerHello.random that marks a HelloRetryRequest (RFC 8446 4.1.3). */
    static final byte[] HELLO_RETRY_REQUEST_RANDOM =
            HexFormat.of().parseHex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");

    /** A HelloRetryRequest is roughly 100 bytes; this leaves room for a CCS record and fragmentation. */
    static final int MAX_RESPONSE_BYTES = 4096;

    private static final int PORT = 443;
    private static final int CONNECT_TIMEOUT_MS = 5000;
    private static final int SOCKET_TIMEOUT_MS = 5000;
    /**
     * Per connection, connect included; one round trip normally takes well under a second. At most
     * three connections (probe, control, probe again), so this adds at most 15s to TLS_ANALYSIS's
     * 45s per host - and the third only follows two fast answers.
     */
    private static final Duration DEADLINE = Duration.ofSeconds(5);

    private static final int CONTENT_CHANGE_CIPHER_SPEC = 20;
    private static final int CONTENT_ALERT = 21;
    private static final int CONTENT_HANDSHAKE = 22;
    private static final int HANDSHAKE_SERVER_HELLO = 2;
    private static final int EXT_SUPPORTED_VERSIONS = 43;
    private static final int EXT_KEY_SHARE = 51;
    private static final int TLS13 = 0x0304;
    private static final int MAX_PLAINTEXT_RECORD = 16384;
    private static final int ALERT_LEVEL_WARNING = 1;
    private static final int ALERT_LEVEL_FATAL = 2;
    private static final int ALERT_CLOSE_NOTIFY = 0;
    private static final int ALERT_HANDSHAKE_FAILURE = 40;
    private static final int ALERT_INSUFFICIENT_SECURITY = 71;
    private static final List<Integer> CIPHER_SUITES = List.of(0x1301, 0x1302, 0x1303);

    /** ECDSA, RSA-PSS, EdDSA, then RSA PKCS#1 - a typical modern client's list. */
    private static final int[] SIGNATURE_ALGORITHMS = {
        0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601
    };

    private static final Pattern DNS_NAME = Pattern.compile("[A-Za-z0-9._-]{1,253}");

    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * Connects to the one address SafeAddressValidator approved, as TlsFetcher#openSocket does, so a
     * second DNS lookup cannot hand the socket a different (internal) address. Never throws.
     */
    public Result probe(String hostname) {
        if (sniName(hostname) == null) {
            return Result.unknown(NO_SNI);
        }
        InetAddress address;
        try {
            address = SafeAddressValidator.resolveSafeAddress(hostname);
        } catch (Exception e) {
            return Result.unknown("could not resolve a safe address: " + e.getClass().getSimpleName());
        }
        return probe(address, PORT, hostname, DEADLINE, SOCKET_TIMEOUT_MS);
    }

    private static final String NO_SNI = "hostname cannot be sent as SNI - not probing the default virtual host";

    /**
     * The hybrid offer; the classical control only if the hybrid offer was refused; and, for a
     * refusal other than a no-shared-group alert, the hybrid offer once more after a successful
     * control. At most three connections, one at a time, all to {@code address}. Address, port and
     * timeouts parameterised so tests can point this at a loopback server. Never throws.
     */
    static Result probe(InetAddress address, int port, String hostname, Duration deadline, int socketTimeoutMs) {
        String sni = sniName(hostname);
        if (sni == null) {
            return Result.unknown(NO_SNI);
        }
        Attempt first = exchange(address, port, sni, OFFERED_GROUPS, deadline, socketTimeoutMs);
        if (!first.refused()) {
            return first.result();
        }
        String refusal = first.result().alert();
        Result control = exchange(address, port, sni, CONTROL_GROUPS, deadline, socketTimeoutMs).result();
        if (control.status() != Status.SUPPORTED) {
            String controlOutcome = control.alert() != null ? control.alert() : control.detail();
            return Result.unknown("hybrid offer got " + refusal + " but the classical control failed (" + controlOutcome
                    + ") - the server may be rejecting this ClientHello itself");
        }
        String controlOk = "classical control got a HelloRetryRequest selecting " + control.group();
        if (!first.weakRefusal()) {
            return new Result(Status.NOT_SUPPORTED, null, refusal, "hybrid offer got " + refusal + "; " + controlOk);
        }
        Attempt second = exchange(address, port, sni, OFFERED_GROUPS, deadline, socketTimeoutMs);
        Result retry = second.result();
        if (retry.status() == Status.SUPPORTED) {
            return new Result(
                    Status.SUPPORTED,
                    retry.group(),
                    null,
                    "HelloRetryRequest selected " + retry.group() + " on the second hybrid offer (the first got "
                            + refusal + ")");
        }
        if (!second.refused()) {
            return Result.unknown("hybrid offer got " + refusal + " and the " + controlOk
                    + ", but a second hybrid offer was inconclusive (" + retry.detail() + ")");
        }
        String evidence = refusal.equals(retry.alert()) ? refusal : refusal + ", then " + retry.alert();
        return new Result(Status.NOT_SUPPORTED, null, evidence, "hybrid offer refused twice (" + evidence + "); " + controlOk);
    }

    /**
     * One connection: send a ClientHello offering {@code groups}, classify the reply. SUPPORTED here
     * means "HelloRetryRequest selecting one of {@code groups}". Never throws.
     */
    private static Attempt exchange(
            InetAddress address, int port, String sni, Map<Integer, String> groups, Duration deadline, int socketTimeoutMs) {
        try (Socket socket = new Socket();
                IoDeadline.Guard guard = IoDeadline.closeAfter(socket, deadline)) {
            try {
                socket.connect(new InetSocketAddress(address, port), CONNECT_TIMEOUT_MS);
                socket.setSoTimeout(socketTimeoutMs);
                OutputStream out = socket.getOutputStream();
                out.write(clientHello(sni, groups));
                out.flush();
                return readReply(socket.getInputStream(), groups, guard);
            } catch (Exception e) {
                // Includes SocketTimeoutException (SO_TIMEOUT) and the deadline closing the socket:
                // silence is never a refusal.
                return Attempt.unknown(guard.expired() ? "deadline exceeded" : "I/O failure: " + e.getClass().getSimpleName());
            }
        } catch (Exception e) {
            return Attempt.unknown("I/O failure: " + e.getClass().getSimpleName());
        }
    }

    /**
     * Reads until the reply can be classified, the byte cap is hit, or the peer closes. Each pass
     * reads at least one byte, so at most MAX_RESPONSE_BYTES passes.
     *
     * <p>Only called once the whole ClientHello has been written. A close (read returns -1) or a
     * reset before any reply byte is a refusal. The deadline closing the socket is not: the
     * watchdog sets {@code guard.expired()} before it closes, and the blocked read then throws
     * "Socket closed", not -1 or a reset. A read timeout throws SocketTimeoutException, which is
     * not a SocketException and so propagates to {@link #exchange} as UNKNOWN.
     */
    private static Attempt readReply(InputStream in, Map<Integer, String> groups, IoDeadline.Guard guard)
            throws java.io.IOException {
        byte[] buffer = new byte[MAX_RESPONSE_BYTES];
        int total = 0;
        while (total < buffer.length) {
            int n;
            try {
                n = in.read(buffer, total, buffer.length - total);
            } catch (java.net.SocketException e) {
                if (total == 0 && !guard.expired() && isConnectionReset(e)) {
                    return refusedAttempt(Refusal.RESET, RESET_WITHOUT_ALERT, "connection reset before any reply");
                }
                throw e;
            }
            if (n < 0) {
                if (total == 0) {
                    return guard.expired()
                            ? Attempt.unknown("deadline exceeded")
                            : refusedAttempt(Refusal.CLOSED, CLOSED_WITHOUT_ALERT, "connection closed before any reply");
                }
                // These bytes already classified as incomplete on the previous pass.
                return Attempt.unknown("truncated reply");
            }
            total += n;
            Attempt attempt;
            try {
                attempt = classifyAttempt(buffer, total, groups);
            } catch (RuntimeException e) {
                return Attempt.unknown("parse failure: " + e.getClass().getSimpleName());
            }
            if (attempt != null) {
                return attempt.awaitingClose() ? afterCloseNotify(in, guard) : attempt;
            }
        }
        return Attempt.unknown("reply exceeded " + MAX_RESPONSE_BYTES + " bytes");
    }

    /**
     * The reply so far is exactly one warning-level close_notify. One more read decides: end of
     * stream or a reset makes it a refusal; any further byte makes it UNKNOWN; a read timeout or
     * the deadline (the server sent close_notify but kept the connection open) propagates as
     * UNKNOWN, like any other silence.
     */
    private static Attempt afterCloseNotify(InputStream in, IoDeadline.Guard guard) throws java.io.IOException {
        int next;
        try {
            next = in.read();
        } catch (java.net.SocketException e) {
            if (!guard.expired() && isConnectionReset(e)) {
                return refusedAttempt(
                        Refusal.CLOSE_NOTIFY_THEN_CLOSED, CLOSE_NOTIFY_THEN_RESET, "warning close_notify, then a reset");
            }
            throw e;
        }
        if (next >= 0) {
            return Attempt.unknown("bytes after a warning close_notify");
        }
        return guard.expired()
                ? Attempt.unknown("deadline exceeded")
                : refusedAttempt(Refusal.CLOSE_NOTIFY_THEN_CLOSED, CLOSE_NOTIFY_THEN_CLOSED, "warning close_notify, then end of stream");
    }

    private static Attempt refusedAttempt(Refusal refusal, String evidence, String detail) {
        return new Attempt(new Result(Status.UNKNOWN, null, evidence, detail), refusal);
    }

    /**
     * The JDK has no exception subtype for a TCP RST: its socket implementation reports ECONNRESET
     * on read as a SocketException whose message is "Connection reset" (or "Connection reset by
     * peer" on some paths). Any other SocketException is not treated as a refusal.
     */
    static boolean isConnectionReset(java.net.SocketException e) {
        String message = e.getMessage();
        return message != null && message.startsWith("Connection reset");
    }

    /** Classifies a complete reply. Pure; incomplete, oversized or malformed input is UNKNOWN. */
    static Result parse(byte[] data) {
        return parse(data, OFFERED_GROUPS);
    }

    static Result parse(byte[] data, Map<Integer, String> groups) {
        if (data == null || data.length > MAX_RESPONSE_BYTES) {
            return Result.unknown("no reply or reply too large");
        }
        try {
            Result result = classify(data, data.length, groups);
            return result != null ? result : Result.unknown(data.length == 0 ? "empty reply" : "truncated reply");
        } catch (RuntimeException e) {
            return Result.unknown("parse failure: " + e.getClass().getSimpleName());
        }
    }

    /**
     * The first {@code length} bytes of {@code data} as TLS records: the final result, or null if
     * more bytes are needed. Handshake records are reassembled (a server may fragment the
     * HelloRetryRequest) into a buffer no larger than the input. One leading ChangeCipherSpec
     * record (middlebox compatibility mode) is skipped.
     */
    static Result classify(byte[] data, int length) {
        return classify(data, length, OFFERED_GROUPS);
    }

    static Result classify(byte[] data, int length, Map<Integer, String> groups) {
        Attempt attempt = classifyAttempt(data, length, groups);
        return attempt == null ? null : attempt.result();
    }

    /** {@link #classify}, keeping whether the reply was an outright refusal. */
    static Attempt classifyAttempt(byte[] data, int length, Map<Integer, String> groups) {
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        int pos = 0;
        int ccsSeen = 0;
        while (true) {
            if (length - pos < 5) {
                return null;
            }
            int type = data[pos] & 0xFF;
            int major = data[pos + 1] & 0xFF;
            int minor = data[pos + 2] & 0xFF;
            int recordLength = u16(data, pos + 3);
            if (major != 3 || minor > 3) {
                return Attempt.unknown("not a TLS record");
            }
            if (recordLength == 0 || recordLength > MAX_PLAINTEXT_RECORD) {
                return Attempt.unknown("invalid record length " + recordLength);
            }
            if (length - pos - 5 < recordLength) {
                return null;
            }
            int body = pos + 5;
            pos = body + recordLength;
            switch (type) {
                case CONTENT_ALERT -> {
                    if (handshake.size() > 0) {
                        return Attempt.unknown("alert in the middle of a handshake message");
                    }
                    Attempt alert = alert(data, body, recordLength);
                    if (alert.awaitingClose() && (body != 5 || pos != length)) {
                        // Must be the first record (no CCS before it) and nothing may follow it.
                        return Attempt.unknown("warning close_notify not alone in the reply");
                    }
                    return alert;
                }
                case CONTENT_CHANGE_CIPHER_SPEC -> {
                    if (++ccsSeen > 1 || recordLength != 1 || data[body] != 1) {
                        return Attempt.unknown("unexpected change_cipher_spec");
                    }
                }
                case CONTENT_HANDSHAKE -> {
                    handshake.write(data, body, recordLength);
                    byte[] message = handshake.toByteArray();
                    if (message.length >= 4) {
                        int messageLength = u24(message, 1);
                        if (messageLength > MAX_RESPONSE_BYTES) {
                            return Attempt.unknown("handshake message too long");
                        }
                        if (message.length >= 4 + messageLength) {
                            // Anything after the first message (e.g. a CCS) is irrelevant to the answer.
                            return Attempt.of(serverHello(message, messageLength, groups));
                        }
                    }
                }
                default -> {
                    return Attempt.unknown("unexpected record type " + type);
                }
            }
        }
    }

    /**
     * Only handshake_failure and insufficient_security mean "no group in common" (RFC 8446 4.1.1);
     * for those the level byte is not checked beyond being 1 or 2, as TLS 1.3 says it can be
     * ignored. Any other alert is a (weaker) refusal only at level fatal (2). A warning-level
     * close_notify comes back with awaitingClose set (see {@link #readReply}); any other
     * warning-level alert is UNKNOWN and not a refusal.
     */
    private static Attempt alert(byte[] data, int body, int recordLength) {
        if (recordLength != 2) {
            return Attempt.unknown("malformed alert");
        }
        int level = data[body] & 0xFF;
        int description = data[body + 1] & 0xFF;
        if (level != ALERT_LEVEL_WARNING && level != ALERT_LEVEL_FATAL) {
            return Attempt.unknown("malformed alert");
        }
        String name = alertName(description);
        if (description == ALERT_HANDSHAKE_FAILURE || description == ALERT_INSUFFICIENT_SECURITY) {
            return new Attempt(
                    new Result(Status.NOT_SUPPORTED, null, name, "server rejected every offered group"),
                    Refusal.NO_SHARED_GROUP);
        }
        if (level == ALERT_LEVEL_FATAL) {
            return new Attempt(new Result(Status.UNKNOWN, null, name, "other fatal alert"), Refusal.OTHER_FATAL_ALERT);
        }
        if (description == ALERT_CLOSE_NOTIFY) {
            return new Attempt(new Result(Status.UNKNOWN, null, name, "warning-level close_notify"), null, true);
        }
        return Attempt.of(new Result(Status.UNKNOWN, null, name, "warning-level alert"));
    }

    /** {@code description} is one unsigned byte, so the result is always a fixed name plus 0-255. */
    private static String alertName(int description) {
        String name = switch (description) {
            case 0 -> "close_notify";
            case 10 -> "unexpected_message";
            case 20 -> "bad_record_mac";
            case 22 -> "record_overflow";
            case 40 -> "handshake_failure";
            case 47 -> "illegal_parameter";
            case 50 -> "decode_error";
            case 70 -> "protocol_version";
            case 71 -> "insufficient_security";
            case 80 -> "internal_error";
            case 86 -> "inappropriate_fallback";
            case 90 -> "user_canceled";
            case 109 -> "missing_extension";
            case 112 -> "unrecognized_name";
            default -> "alert";
        };
        return name + " (" + description + ")";
    }

    /** {@code message} holds at least the whole message: type(1) length(3) body(messageLength). */
    private static Result serverHello(byte[] message, int messageLength, Map<Integer, String> groups) {
        if ((message[0] & 0xFF) != HANDSHAKE_SERVER_HELLO) {
            return Result.unknown("first handshake message is not a ServerHello");
        }
        int pos = 4;
        int end = 4 + messageLength;
        // legacy_version(2) random(32) session_id length(1)
        if (end - pos < 35) {
            return Result.unknown("ServerHello too short");
        }
        int legacyVersion = u16(message, pos);
        boolean helloRetry = Arrays.equals(
                message, pos + 2, pos + 34, HELLO_RETRY_REQUEST_RANDOM, 0, HELLO_RETRY_REQUEST_RANDOM.length);
        pos += 34;
        int sessionIdLength = message[pos] & 0xFF;
        pos += 1;
        if (sessionIdLength > 32 || end - pos < sessionIdLength + 3) {
            return Result.unknown("malformed ServerHello");
        }
        pos += sessionIdLength;
        int cipherSuite = u16(message, pos);
        int compression = message[pos + 2] & 0xFF;
        pos += 3;
        if (legacyVersion != 0x0303 || compression != 0) {
            return Result.unknown("ServerHello is not TLS 1.3");
        }
        if (end - pos < 2) {
            return Result.unknown("ServerHello has no extensions (TLS 1.2 or older)");
        }
        int extensionsLength = u16(message, pos);
        pos += 2;
        if (extensionsLength != end - pos) {
            return Result.unknown("malformed ServerHello extensions");
        }
        Integer selectedVersion = null;
        Integer selectedGroup = null;
        while (pos < end) {
            if (end - pos < 4) {
                return Result.unknown("malformed ServerHello extensions");
            }
            int extType = u16(message, pos);
            int extLength = u16(message, pos + 2);
            pos += 4;
            if (end - pos < extLength) {
                return Result.unknown("malformed ServerHello extensions");
            }
            if (extType == EXT_SUPPORTED_VERSIONS) {
                if (selectedVersion != null || extLength != 2) {
                    return Result.unknown("malformed supported_versions");
                }
                selectedVersion = u16(message, pos);
            } else if (extType == EXT_KEY_SHARE) {
                // HelloRetryRequest: just the selected group. A real ServerHello: group + key.
                if (selectedGroup != null || extLength < 2) {
                    return Result.unknown("malformed key_share");
                }
                selectedGroup = u16(message, pos);
            }
            pos += extLength;
        }
        if (selectedVersion == null || selectedVersion != TLS13) {
            return Result.unknown("server did not select TLS 1.3");
        }
        if (!CIPHER_SUITES.contains(cipherSuite)) {
            return Result.unknown("server selected a cipher suite that was not offered");
        }
        if (!helloRetry) {
            // No key share was sent, so a full ServerHello is a protocol violation.
            return Result.unknown("ServerHello instead of HelloRetryRequest");
        }
        if (selectedGroup == null) {
            return Result.unknown("HelloRetryRequest without key_share");
        }
        String group = groups.get(selectedGroup);
        if (group == null) {
            return Result.unknown(String.format("HelloRetryRequest selected unoffered group 0x%04X", selectedGroup));
        }
        return new Result(Status.SUPPORTED, group, null, "HelloRetryRequest selected " + group);
    }

    /** The hybrid-offer ClientHello record, built from fixed values plus 64 random bytes and the SNI name. */
    static byte[] clientHello(String hostname) {
        return clientHello(hostname, OFFERED_GROUPS);
    }

    /** The probe and the control share this; only {@code groups} differs. */
    static byte[] clientHello(String hostname, Map<Integer, String> groups) {
        String sni = sniName(hostname);
        if (sni == null) {
            throw new IllegalArgumentException("not a valid SNI name");
        }
        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        byte[] name = sni.getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream serverName = new ByteArrayOutputStream();
        putU16(serverName, name.length + 3);
        serverName.write(0); // host_name
        putU16(serverName, name.length);
        serverName.writeBytes(name);
        extension(extensions, 0, serverName.toByteArray());
        extension(extensions, EXT_SUPPORTED_VERSIONS, new byte[] {2, 0x03, 0x04});
        ByteArrayOutputStream sigAlgs = new ByteArrayOutputStream();
        putU16(sigAlgs, SIGNATURE_ALGORITHMS.length * 2);
        for (int alg : SIGNATURE_ALGORITHMS) {
            putU16(sigAlgs, alg);
        }
        extension(extensions, 13, sigAlgs.toByteArray());
        ByteArrayOutputStream groupList = new ByteArrayOutputStream();
        putU16(groupList, groups.size() * 2);
        groups.keySet().forEach(group -> putU16(groupList, group));
        extension(extensions, 10, groupList.toByteArray());
        extension(extensions, EXT_KEY_SHARE, new byte[] {0, 0}); // empty client_shares

        ByteArrayOutputStream hello = new ByteArrayOutputStream();
        putU16(hello, 0x0303);
        hello.writeBytes(randomBytes(32));
        hello.write(32);
        hello.writeBytes(randomBytes(32));
        putU16(hello, CIPHER_SUITES.size() * 2);
        CIPHER_SUITES.forEach(suite -> putU16(hello, suite));
        hello.write(1);
        hello.write(0); // null compression
        byte[] extensionBytes = extensions.toByteArray();
        putU16(hello, extensionBytes.length);
        hello.writeBytes(extensionBytes);
        byte[] helloBytes = hello.toByteArray();

        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(CONTENT_HANDSHAKE);
        putU16(record, 0x0301); // legacy_record_version, as RFC 8446 5.1 permits for the first ClientHello
        putU16(record, helloBytes.length + 4);
        record.write(1); // client_hello
        record.write((helloBytes.length >>> 16) & 0xFF);
        putU16(record, helloBytes.length & 0xFFFF);
        record.writeBytes(helloBytes);
        return record.toByteArray();
    }

    /** The name to send as SNI (RFC 6066: a DNS name, no trailing dot, never an IP literal), or null. */
    static String sniName(String hostname) {
        if (hostname == null) {
            return null;
        }
        String name = hostname.endsWith(".") ? hostname.substring(0, hostname.length() - 1) : hostname;
        if (!DNS_NAME.matcher(name).matches() || isIpLiteral(name) || name.startsWith(".") || name.contains("..")) {
            return null;
        }
        return name;
    }

    private static boolean isIpLiteral(String host) {
        return host.chars().allMatch(c -> c == '.' || (c >= '0' && c <= '9'));
    }

    private static void extension(ByteArrayOutputStream out, int type, byte[] body) {
        putU16(out, type);
        putU16(out, body.length);
        out.writeBytes(body);
    }

    private static byte[] randomBytes(int n) {
        byte[] bytes = new byte[n];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static void putU16(ByteArrayOutputStream out, int value) {
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
    }

    private static int u16(byte[] data, int pos) {
        return ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
    }

    private static int u24(byte[] data, int pos) {
        return ((data[pos] & 0xFF) << 16) | ((data[pos + 1] & 0xFF) << 8) | (data[pos + 2] & 0xFF);
    }
}
