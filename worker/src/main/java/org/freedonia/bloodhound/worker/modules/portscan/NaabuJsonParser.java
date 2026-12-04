package org.freedonia.bloodhound.worker.modules.portscan;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;
import java.util.SortedSet;
import java.util.TreeSet;

/**
 * Pure parse of naabu's {@code -json -silent} output (one JSON object per
 * open port found, e.g. {@code {"ip":"1.2.3.4","port":443,"protocol":"tcp",
 * "tls":false,"timestamp":"..."}}) into a deduplicated, sorted port list -
 * no process invocation, fully unit-testable against canned output.
 *
 * <p>Deduplication matters here: naabu retries each port up to
 * {@code -retries} times and emits one line per successful probe, so a port
 * that answered on every retry appears more than once in the raw output.
 *
 * <p>The output is treated as untrusted: a line counts only if it is a JSON object whose
 * {@code port} is an integer in 1-65535 and, when an expected address is given, whose {@code ip}
 * is that same address (compared as addresses, so IPv6 spelling differences do not matter).
 * Anything else - status text, a non-integer or out-of-range port (Jackson's {@code asInt()}
 * used to turn those into port 0), a result for some other address - is skipped.
 */
public final class NaabuJsonParser {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private NaabuJsonParser() {}

    public static List<Integer> parseOpenPorts(String jsonLines) {
        return parseOpenPorts(jsonLines, null);
    }

    public static List<Integer> parseOpenPorts(String jsonLines, InetAddress expectedAddress) {
        if (jsonLines == null || jsonLines.isBlank()) {
            return List.of();
        }
        SortedSet<Integer> ports = new TreeSet<>();
        for (String line : jsonLines.split("\\r?\\n")) {
            parseLine(line, expectedAddress).ifPresent(ports::add);
        }
        return new ArrayList<>(ports);
    }

    /** One output line's open port, or empty when the line is not a valid result for {@code expectedAddress}. */
    static OptionalInt parseLine(String line, InetAddress expectedAddress) {
        if (line == null || line.isBlank()) {
            return OptionalInt.empty();
        }
        JsonNode node;
        try {
            node = MAPPER.readTree(line);
        } catch (Exception e) {
            // naabu occasionally emits a non-JSON status line even with -silent - skip it.
            return OptionalInt.empty();
        }
        if (node == null || !node.isObject()) {
            return OptionalInt.empty();
        }
        JsonNode port = node.get("port");
        if (port == null || !port.isInt() || port.intValue() < 1 || port.intValue() > 65535) {
            return OptionalInt.empty();
        }
        if (expectedAddress != null && !sameAddress(node.get("ip"), expectedAddress)) {
            return OptionalInt.empty();
        }
        return OptionalInt.of(port.intValue());
    }

    private static boolean sameAddress(JsonNode ip, InetAddress expected) {
        if (ip == null || !ip.isTextual()) {
            return false;
        }
        try {
            // ofLiteral never does a DNS lookup - a non-literal value is rejected, not resolved.
            return InetAddress.ofLiteral(ip.textValue()).equals(expected);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
