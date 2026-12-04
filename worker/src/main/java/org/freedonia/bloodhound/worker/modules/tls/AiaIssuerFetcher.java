package org.freedonia.bloodhound.worker.modules.tls;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.freedonia.bloodhound.common.net.IoDeadline;
import org.freedonia.bloodhound.common.net.SafeAddressValidator;
import org.freedonia.bloodhound.common.net.ScanUserAgent;

/**
 * Fetches the CA certificate(s) published at a certificate's Authority Information Access "CA
 * Issuers" URL - the only network request behind TLS_CERT_CHAIN_INCOMPLETE (see ChainCompleter).
 *
 * <p><b>The URL is attacker-controlled.</b> It comes from a certificate the scanned server chose,
 * and nothing about that certificate has been verified when it is read (a hostile server can
 * serve a home-made leaf with any URL in it). So the request is as narrow as a CA's AIA endpoint
 * allows:
 *
 * <ul>
 *   <li>URL: {@code http://} only (what CAs publish - RFC 5280 4.2.2.1, CA/Browser Forum Baseline
 *       Requirements 7.1.2), printable ASCII, at most {@link #MAX_URL_CHARS} characters, no user
 *       info, port absent or 80, and the host a DNS name of two or more labels - no IP literal in
 *       any form (dotted, bracketed IPv6, or the numeric shorthands browsers accept, see
 *       {@link SafeAddressValidator#endsInANumber}). Port 80 only: every public CA serves its
 *       AIA certificates on the default port, and allowing others would let a scanned server aim
 *       this request at any TCP service on any public host instead of only at web servers.
 *   <li>Address: the name is resolved once and the resolved address checked against
 *       {@link SafeAddressValidator} - in this class, not in the injectable lookup, so a test
 *       cannot bypass it - and the socket connects to that exact address, so DNS rebinding cannot
 *       swap it between check and connect (the same pattern as TlsFetcher#openSocket). Plain
 *       {@code Socket(Proxy.NO_PROXY)}: no proxy, whatever the JVM's proxy properties say.
 *   <li>Request: one {@code GET} as HTTP/1.0 (so no chunked or persistent-connection handling is
 *       needed), carrying only {@code Host}, the platform's generic {@link ScanUserAgent},
 *       {@code Accept} and {@code Connection: close}. No cookies, no authentication, nothing
 *       about the scanned host or target. Redirects are not followed.
 *   <li>Bounds: {@link #CONNECT_TIMEOUT_MS} to connect, {@link #READ_TIMEOUT_MS} per read, and
 *       {@link #FETCH_DEADLINE} (or the caller's smaller budget) for the whole fetch including the
 *       DNS lookup, enforced by a watchdog that closes the socket (see {@link IoDeadline}) so a
 *       server that dribbles bytes cannot hold it open. Headers capped at
 *       {@link #MAX_HEADER_BYTES}, body at {@link #MAX_BODY_BYTES}, certificates accepted from one
 *       response at {@link #MAX_CERTIFICATES_PER_RESPONSE}.
 *   <li>Body: parsed only by the JDK's {@code CertificateFactory("X.509").generateCertificates},
 *       which reads a DER certificate, PEM certificates or a PKCS#7 certs-only bundle. Whether a
 *       parsed certificate is any use (issued the certificate being completed, is a CA) is
 *       ChainCompleter's check; nothing fetched is ever treated as a trust anchor.
 * </ul>
 *
 * <p>{@link #fetch} never throws.
 */
public class AiaIssuerFetcher {

    static final int MAX_URL_CHARS = 1024;
    static final int HTTP_PORT = 80;
    static final int CONNECT_TIMEOUT_MS = 3_000;
    static final int READ_TIMEOUT_MS = 3_000;
    /** The whole fetch: DNS lookup, connect, request, headers and body. */
    static final Duration FETCH_DEADLINE = Duration.ofSeconds(4);
    static final int MAX_HEADER_BYTES = 8 * 1024;
    /** An intermediate certificate is about 1-2 KB; a PKCS#7 bundle of a few of them well under this. */
    static final int MAX_BODY_BYTES = 64 * 1024;
    static final int MAX_CERTIFICATES_PER_RESPONSE = 8;

    /** OID 1.3.6.1.5.5.7.1.1, id-pe-authorityInfoAccess. */
    private static final String AIA_EXTENSION_OID = "1.3.6.1.5.5.7.1.1";
    /** DER content octets of OID 1.3.6.1.5.5.7.48.2, id-ad-caIssuers. */
    private static final byte[] CA_ISSUERS_OID = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02};
    /** Most AccessDescription entries looked at in one AIA extension. */
    private static final int MAX_ACCESS_DESCRIPTIONS = 16;

    /** Two or more LDH labels, 1-63 characters each, 253 in all. */
    private static final Pattern DNS_NAME = Pattern.compile(
            "(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+");
    private static final Pattern STATUS_LINE = Pattern.compile("HTTP/1\\.[01] (\\d{3})(?: .*)?");

    /**
     * OK: certificates parsed from a 200 response (not yet checked as issuers). REFUSED_URL: the
     * URL is outside what this class will request - nothing was sent. UNAVAILABLE: the answer
     * could not be obtained for a reason that may be ours or temporary (DNS, refused by the SSRF
     * check, connect or read failure, timeout, a 5xx/408/429). UNUSABLE: the server answered, and
     * the answer is not a certificate this class accepts (redirect, other status, oversize,
     * unparseable).
     */
    public enum Status {
        OK,
        REFUSED_URL,
        UNAVAILABLE,
        UNUSABLE
    }

    /** reason: this class's own fixed wording, never text from the URL or the response. */
    public record Result(Status status, List<X509Certificate> certificates, String reason) {
        public Result {
            certificates = certificates == null ? List.of() : List.copyOf(certificates);
        }

        static Result ok(List<X509Certificate> certificates) {
            return new Result(Status.OK, certificates, "fetched");
        }

        static Result of(Status status, String reason) {
            return new Result(status, List.of(), reason);
        }
    }

    /** Where ChainCompleter gets issuer certificates from - an interface so its tests never touch the network. */
    @FunctionalInterface
    public interface Source {
        /** budget: the most time this fetch may take, at most {@link #FETCH_DEADLINE} is used. Never throws. */
        Result fetch(String url, Duration budget);
    }

    /** The DNS lookup only; the result is checked by {@link SafeAddressValidator} afterwards regardless. */
    @FunctionalInterface
    interface Lookup {
        InetAddress resolve(String host) throws IOException;
    }

    /** Opens a TCP connection to an address that has already passed the SSRF check. */
    @FunctionalInterface
    interface Dialer {
        Socket connect(InetAddress address, int port, int timeoutMs) throws IOException;
    }

    private final Lookup lookup;
    private final Dialer dialer;
    private final int readTimeoutMs;
    private final Duration fetchDeadline;

    public AiaIssuerFetcher() {
        this(SafeAddressValidator::resolveSafeAddress, AiaIssuerFetcher::dial, READ_TIMEOUT_MS, FETCH_DEADLINE);
    }

    /**
     * Tests only: they replace the DNS lookup and the dial, so a loopback server can stand in for a
     * public host. The SSRF check between the two is not replaceable - a test lookup that returns
     * a loopback address is refused exactly as in production.
     */
    AiaIssuerFetcher(Lookup lookup, Dialer dialer, int readTimeoutMs, Duration fetchDeadline) {
        this.lookup = lookup;
        this.dialer = dialer;
        this.readTimeoutMs = readTimeoutMs;
        this.fetchDeadline = fetchDeadline;
    }

    private static Socket dial(InetAddress address, int port, int timeoutMs) throws IOException {
        Socket socket = new Socket(Proxy.NO_PROXY);
        try {
            socket.connect(new InetSocketAddress(address, port), timeoutMs);
            return socket;
        } catch (IOException | RuntimeException e) {
            socket.close();
            throw e;
        }
    }

    /** host: lower-case DNS name; requestTarget: raw path plus query, as sent on the request line. */
    record Target(String host, String requestTarget) {}

    /** Null when the URL is outside the policy in the class comment. */
    static Target parseUrl(String url) {
        if (url == null || url.isEmpty() || url.length() > MAX_URL_CHARS) {
            return null;
        }
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return null;
            }
        }
        URI uri;
        try {
            uri = new URI(url);
        } catch (URISyntaxException e) {
            return null;
        }
        if (!"http".equalsIgnoreCase(uri.getScheme()) || uri.isOpaque() || uri.getRawUserInfo() != null) {
            return null;
        }
        String rawAuthority = uri.getRawAuthority();
        if (rawAuthority == null || rawAuthority.indexOf('@') >= 0) {
            return null;
        }
        if (uri.getPort() != -1 && uri.getPort() != HTTP_PORT) {
            return null;
        }
        String host = uri.getHost();
        if (host == null || host.startsWith("[")) {
            return null;
        }
        host = host.toLowerCase(Locale.ROOT);
        if (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (!DNS_NAME.matcher(host).matches() || SafeAddressValidator.endsInANumber(host)) {
            return null;
        }
        String path = uri.getRawPath();
        if (path == null || path.isEmpty()) {
            path = "/";
        }
        if (!path.startsWith("/")) {
            return null;
        }
        String query = uri.getRawQuery();
        return new Target(host, query == null ? path : path + "?" + query);
    }

    /** See {@link Source#fetch}; {@code fetcher::fetch} is the production Source. Never throws. */
    public Result fetch(String url, Duration budget) {
        try {
            return fetchOrThrow(url, budget);
        } catch (Exception e) {
            return Result.of(Status.UNAVAILABLE, "unexpected failure: " + e.getClass().getSimpleName());
        }
    }

    private Result fetchOrThrow(String url, Duration budget) throws Exception {
        Target target = parseUrl(url);
        if (target == null) {
            return Result.of(Status.REFUSED_URL, "URL refused by policy");
        }
        Duration allowed = budget == null || budget.compareTo(fetchDeadline) > 0 ? fetchDeadline : budget;
        if (allowed.isNegative() || allowed.isZero()) {
            return Result.of(Status.UNAVAILABLE, "no time left");
        }
        long deadlineNanos = System.nanoTime() + allowed.toNanos();

        InetAddress address;
        try {
            address = resolveWithin(target.host(), remainingMillis(deadlineNanos));
        } catch (TimeoutException e) {
            return Result.of(Status.UNAVAILABLE, "DNS lookup timed out");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Result.of(Status.UNAVAILABLE, "interrupted");
        } catch (ExecutionException e) {
            return Result.of(
                    Status.UNAVAILABLE,
                    e.getCause() instanceof java.net.UnknownHostException
                            ? "did not resolve"
                            : "refused by the SSRF check");
        }
        // Checked here as well as in the production lookup (SafeAddressValidator.resolveSafeAddress)
        // so that the check cannot be swapped out with the lookup.
        if (address == null
                || (!SafeAddressValidator.isHostnameAllowlisted(target.host())
                        && SafeAddressValidator.isUnsafeToConnect(address))) {
            return Result.of(Status.UNAVAILABLE, "refused by the SSRF check");
        }

        long connectMs = Math.min(CONNECT_TIMEOUT_MS, remainingMillis(deadlineNanos));
        if (connectMs <= 0) {
            return Result.of(Status.UNAVAILABLE, "no time left");
        }
        Socket socket;
        try {
            socket = dialer.connect(address, HTTP_PORT, (int) connectMs);
        } catch (IOException e) {
            return Result.of(Status.UNAVAILABLE, "connect failed");
        }
        long remaining = remainingMillis(deadlineNanos);
        try (socket;
                IoDeadline.Guard guard = IoDeadline.closeAfter(socket, Duration.ofMillis(Math.max(1, remaining)))) {
            try {
                socket.setSoTimeout(readTimeoutMs);
                return exchange(socket, target);
            } catch (IOException e) {
                return Result.of(Status.UNAVAILABLE, guard.expired() ? "deadline exceeded" : "read failed");
            }
        }
    }

    private InetAddress resolveWithin(String host, long timeoutMs)
            throws InterruptedException, ExecutionException, TimeoutException {
        if (timeoutMs <= 0) {
            throw new TimeoutException();
        }
        // getaddrinfo has no timeout of its own; the lookup runs on its own (virtual) thread so the
        // fetch deadline holds. A lookup left running ends when the system resolver gives up.
        CompletableFuture<InetAddress> resolved = new CompletableFuture<>();
        Thread.ofVirtual().name("aia-dns").start(() -> {
            try {
                resolved.complete(lookup.resolve(host));
            } catch (Throwable t) {
                resolved.completeExceptionally(t);
            }
        });
        return resolved.get(timeoutMs, TimeUnit.MILLISECONDS);
    }

    private static long remainingMillis(long deadlineNanos) {
        return TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime());
    }

    private static Result exchange(Socket socket, Target target) throws IOException {
        String request = "GET " + target.requestTarget() + " HTTP/1.0\r\n"
                + "Host: " + target.host() + "\r\n"
                + "User-Agent: " + ScanUserAgent.VALUE + "\r\n"
                + "Accept: application/pkix-cert, application/pkcs7-mime, application/x-x509-ca-cert, */*\r\n"
                + "Connection: close\r\n"
                + "\r\n";
        OutputStream out = socket.getOutputStream();
        out.write(request.getBytes(StandardCharsets.US_ASCII));
        out.flush();

        InputStream in = socket.getInputStream();
        String head = readHead(in);
        if (head == null) {
            return Result.of(Status.UNUSABLE, "malformed or oversized response headers");
        }
        String[] lines = head.split("\r?\n");
        Matcher status = STATUS_LINE.matcher(lines[0]);
        if (!status.matches()) {
            return Result.of(Status.UNUSABLE, "not an HTTP response");
        }
        int code = Integer.parseInt(status.group(1));
        if (code != 200) {
            if (code >= 300 && code < 400) {
                return Result.of(Status.UNUSABLE, "redirect not followed (HTTP " + code + ")");
            }
            if (code >= 500 || code == 408 || code == 429) {
                return Result.of(Status.UNAVAILABLE, "HTTP " + code);
            }
            return Result.of(Status.UNUSABLE, "HTTP " + code);
        }
        long contentLength = -1;
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = lines[i].substring(colon + 1).trim();
            switch (name) {
                case "content-length" -> {
                    if (contentLength != -1 || !value.matches("\\d{1,9}")) {
                        return Result.of(Status.UNUSABLE, "invalid Content-Length");
                    }
                    contentLength = Long.parseLong(value);
                }
                case "transfer-encoding" -> {
                    return Result.of(Status.UNUSABLE, "transfer-encoded response");
                }
                case "content-encoding" -> {
                    if (!value.equalsIgnoreCase("identity")) {
                        return Result.of(Status.UNUSABLE, "content-encoded response");
                    }
                }
                default -> {
                    // not needed
                }
            }
        }
        if (contentLength > MAX_BODY_BYTES) {
            return Result.of(Status.UNUSABLE, "response larger than " + MAX_BODY_BYTES + " bytes");
        }
        byte[] body = readBody(in, contentLength);
        if (body == null) {
            return Result.of(Status.UNUSABLE, "response larger than " + MAX_BODY_BYTES + " bytes");
        }
        if (contentLength >= 0 && body.length != contentLength) {
            return Result.of(Status.UNUSABLE, "response shorter than its Content-Length");
        }
        return parseCertificates(body);
    }

    /** The status line and headers, without the blank line; null when over the cap or the stream ends first. */
    private static String readHead(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int last = -1;
        int beforeLast = -1;
        int third = -1;
        while (head.size() < MAX_HEADER_BYTES) {
            int b = in.read();
            if (b < 0) {
                return null;
            }
            head.write(b);
            boolean crlfcrlf = third == '\r' && beforeLast == '\n' && last == '\r' && b == '\n';
            boolean lflf = last == '\n' && b == '\n';
            if (crlfcrlf || lflf) {
                String text = head.toString(StandardCharsets.ISO_8859_1);
                return text.strip();
            }
            third = beforeLast;
            beforeLast = last;
            last = b;
        }
        return null;
    }

    /** Exactly contentLength bytes (or fewer if the stream ends), or to end of stream when it is -1; null past the cap. */
    private static byte[] readBody(InputStream in, long contentLength) throws IOException {
        int limit = contentLength >= 0 ? (int) contentLength : MAX_BODY_BYTES + 1;
        byte[] body = in.readNBytes(limit);
        if (body.length > MAX_BODY_BYTES) {
            return null;
        }
        return body;
    }

    static Result parseCertificates(byte[] body) {
        if (body.length == 0) {
            return Result.of(Status.UNUSABLE, "empty response");
        }
        Collection<? extends Certificate> parsed;
        try {
            parsed = CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(body));
        } catch (Exception e) {
            return Result.of(Status.UNUSABLE, "response is not a certificate");
        }
        if (parsed == null || parsed.isEmpty()) {
            return Result.of(Status.UNUSABLE, "response is not a certificate");
        }
        if (parsed.size() > MAX_CERTIFICATES_PER_RESPONSE) {
            return Result.of(Status.UNUSABLE, "more than " + MAX_CERTIFICATES_PER_RESPONSE + " certificates in one response");
        }
        List<X509Certificate> certificates = new ArrayList<>();
        for (Certificate cert : parsed) {
            if (cert instanceof X509Certificate x509) {
                certificates.add(x509);
            }
        }
        if (certificates.isEmpty()) {
            return Result.of(Status.UNUSABLE, "response is not a certificate");
        }
        return Result.ok(certificates);
    }

    /**
     * The first {@code max} CA Issuers URIs in the certificate's Authority Information Access
     * extension, in order, as raw strings (checked later by {@link #parseUrl}). Read with a small
     * bounds-checked DER reader: the extension is server-chosen. Empty when there is none or it
     * cannot be read.
     */
    static List<String> caIssuerUrls(X509Certificate cert, int max) {
        List<String> urls = new ArrayList<>();
        try {
            byte[] ext = cert.getExtensionValue(AIA_EXTENSION_OID);
            if (ext == null) {
                return urls;
            }
            Der octets = Der.read(ext, 0, ext.length);
            if (octets == null || octets.tag() != 0x04 || octets.end() != ext.length) {
                return urls;
            }
            Der sequence = Der.read(ext, octets.contentStart(), octets.end());
            if (sequence == null || sequence.tag() != 0x30) {
                return urls;
            }
            int pos = sequence.contentStart();
            int seen = 0;
            while (pos < sequence.end() && urls.size() < max && seen < MAX_ACCESS_DESCRIPTIONS) {
                Der description = Der.read(ext, pos, sequence.end());
                if (description == null || description.tag() != 0x30) {
                    return urls;
                }
                seen++;
                pos = description.end();
                Der method = Der.read(ext, description.contentStart(), description.end());
                if (method == null || method.tag() != 0x06) {
                    continue;
                }
                Der location = Der.read(ext, method.end(), description.end());
                if (location == null || location.tag() != (byte) 0x86) { // [6] IMPLICIT IA5String: URI
                    continue;
                }
                byte[] oid = Arrays.copyOfRange(ext, method.contentStart(), method.end());
                if (!Arrays.equals(oid, CA_ISSUERS_OID)) {
                    continue;
                }
                int length = location.end() - location.contentStart();
                if (length <= 0 || length > MAX_URL_CHARS) {
                    continue;
                }
                urls.add(new String(ext, location.contentStart(), length, StandardCharsets.ISO_8859_1));
            }
        } catch (RuntimeException e) {
            return urls;
        }
        return urls;
    }

    /** One DER TLV: single-byte tag, definite length of at most 4 bytes, content inside [start, end). */
    private record Der(byte tag, int contentStart, int end) {
        static Der read(byte[] data, int start, int limit) {
            if (start < 0 || start + 2 > limit || limit > data.length) {
                return null;
            }
            byte tag = data[start];
            if ((tag & 0x1F) == 0x1F) {
                return null; // high-tag-number form: never used here
            }
            int first = data[start + 1] & 0xFF;
            int pos = start + 2;
            long length;
            if (first < 0x80) {
                length = first;
            } else {
                int bytes = first & 0x7F;
                if (bytes == 0 || bytes > 4 || pos + bytes > limit) {
                    return null; // indefinite or absurd length
                }
                length = 0;
                for (int i = 0; i < bytes; i++) {
                    length = (length << 8) | (data[pos++] & 0xFF);
                }
            }
            if (length > limit - pos) {
                return null;
            }
            return new Der(tag, pos, pos + (int) length);
        }
    }
}
