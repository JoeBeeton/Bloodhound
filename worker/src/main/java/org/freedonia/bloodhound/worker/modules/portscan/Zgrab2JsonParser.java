package org.freedonia.bloodhound.worker.modules.portscan;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure parse of zgrab2's per-target JSON output - no process invocation,
 * fully unit-testable against canned output. Schemas below confirmed against
 * a real zgrab2 v1.0.0 build, not guessed from documentation:
 *
 * <pre>
 * banner: {"ip":"1.2.3.4","data":{"banner":{"status":"success","result":{"banner":"SSH-2.0-..."}}}}
 * http:   {"ip":"1.2.3.4","data":{"http":{"status":"success","result":{"response":{"headers":{"server":["Apache/2.4.7"]}}}}}}
 * ssh:    {"ip":"1.2.3.4","data":{"ssh":{"status":"success","result":{"server_key_exchange":{
 *             "kex_algorithms":[...],"host_key_algorithms":[...],
 *             "client_to_server_ciphers":[...],"server_to_client_ciphers":[...],
 *             "client_to_server_macs":[...],"server_to_client_macs":[...]}}}}} (captured live
 *             against github.com:22)
 * </pre>
 *
 * On any non-"success" status (connection-timeout, connection-refused, ...)
 * there's no {@code result} node - both methods return empty in that case,
 * same as "nothing identified" rather than an error, since an unidentified
 * port is still a legitimately open one.
 */
public final class Zgrab2JsonParser {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /**
     * A plausible SSH algorithm name (RFC 4251 6: printable US-ASCII, at most 64 characters), narrowed
     * to the characters real names use. The lists are chosen by the scanned server, which may be
     * hostile; {@link #parseSshAlgorithms} drops (never truncates) anything else.
     */
    static final Pattern SSH_ALGORITHM_NAME = Pattern.compile("[A-Za-z0-9@._+-]{1,64}");

    /** Most names kept per SSH algorithm list; real servers offer a few dozen at most. */
    static final int SSH_ALGORITHM_LIST_MAX_ENTRIES = 100;

    /**
     * Longest banner or Server header {@link #sanitizeServerText} keeps; a product/version string is
     * tens of characters. Longer text is cut and ends in {@link #TRUNCATION_MARKER}, within this cap.
     */
    static final int MAX_SERVER_TEXT_CHARS = 200;

    static final String TRUNCATION_MARKER = "...";

    private Zgrab2JsonParser() {}

    /** The service banner, sanitised by {@link #sanitizeServerText}; empty when none or nothing printable remains. */
    public static Optional<String> parseBannerText(String json) {
        JsonNode result = successResult(json, "banner");
        if (result == null) {
            return Optional.empty();
        }
        return sanitized(result.path("banner").asText(null));
    }

    public static Optional<String> parseHttpServerHeader(String json) {
        JsonNode result = successResult(json, "http");
        if (result == null) {
            return Optional.empty();
        }
        JsonNode server = result.path("response").path("headers").path("server");
        if (server.isArray() && server.size() > 0) {
            return sanitized(server.get(0).asText(null));
        }
        return Optional.empty();
    }

    /**
     * Banner and Server-header text is chosen by the scanned server, which may be hostile, and ends
     * up in stored findings (web UI, CSV export, MCP tools). This is the one
     * place it enters the worker: keep printable ASCII (0x20-0x7E) only, turn every other character
     * (CR, LF, TAB, ESC, NUL, any non-ASCII) into a space, collapse whitespace runs, trim, and cap at
     * {@link #MAX_SERVER_TEXT_CHARS}. Markup such as {@code <} stays: escaping is each output's job.
     * Stops reading once past the cap, so a 1 MB banner costs no more than a short one.
     */
    static String sanitizeServerText(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(Math.min(raw.length(), MAX_SERVER_TEXT_CHARS + 1));
        boolean pendingSpace = false;
        for (int i = 0; i < raw.length() && out.length() <= MAX_SERVER_TEXT_CHARS; i++) {
            char c = raw.charAt(i);
            if (c > 0x20 && c <= 0x7E) {
                if (pendingSpace && out.length() > 0) {
                    out.append(' ');
                }
                pendingSpace = false;
                out.append(c);
            } else {
                pendingSpace = true;
            }
        }
        if (out.length() > MAX_SERVER_TEXT_CHARS) {
            out.setLength(MAX_SERVER_TEXT_CHARS - TRUNCATION_MARKER.length());
            return out.toString().stripTrailing() + TRUNCATION_MARKER;
        }
        return out.toString();
    }

    private static Optional<String> sanitized(String raw) {
        String clean = sanitizeServerText(raw);
        return clean.isEmpty() ? Optional.empty() : Optional.of(clean);
    }

    /**
     * The server's own offered algorithm lists - both directions' ciphers/MACs unioned (client-to-server
     * and server-to-client are near-always identical in practice, but union rather than assume). Every
     * name matches {@link #SSH_ALGORITHM_NAME} and each list holds at most
     * {@link #SSH_ALGORITHM_LIST_MAX_ENTRIES} names.
     */
    public record SshAlgorithms(
            List<String> kexAlgorithms, List<String> hostKeyAlgorithms, List<String> ciphers, List<String> macs) {}

    public static Optional<SshAlgorithms> parseSshAlgorithms(String json) {
        JsonNode result = successResult(json, "ssh");
        if (result == null) {
            return Optional.empty();
        }
        JsonNode kex = result.path("server_key_exchange");
        if (kex.isMissingNode()) {
            return Optional.empty();
        }
        Set<String> ciphers = new LinkedHashSet<>();
        ciphers.addAll(toSshAlgorithmNames(kex.path("client_to_server_ciphers")));
        ciphers.addAll(toSshAlgorithmNames(kex.path("server_to_client_ciphers")));
        Set<String> macs = new LinkedHashSet<>();
        macs.addAll(toSshAlgorithmNames(kex.path("client_to_server_macs")));
        macs.addAll(toSshAlgorithmNames(kex.path("server_to_client_macs")));
        return Optional.of(new SshAlgorithms(
                capped(toSshAlgorithmNames(kex.path("kex_algorithms"))),
                capped(toSshAlgorithmNames(kex.path("host_key_algorithms"))),
                capped(ciphers), capped(macs)));
    }

    /** The array's textual entries that are valid SSH algorithm names; anything else is dropped. */
    private static List<String> toSshAlgorithmNames(JsonNode arrayNode) {
        List<String> result = new ArrayList<>();
        if (arrayNode.isArray()) {
            for (JsonNode n : arrayNode) {
                if (n.isTextual() && SSH_ALGORITHM_NAME.matcher(n.asText()).matches()) {
                    result.add(n.asText());
                }
            }
        }
        return result;
    }

    private static List<String> capped(Collection<String> names) {
        return names.stream().limit(SSH_ALGORITHM_LIST_MAX_ENTRIES).toList();
    }

    private static JsonNode successResult(String json, String moduleName) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            JsonNode root = MAPPER.readTree(json);
            JsonNode module = root.path("data").path(moduleName);
            if (!"success".equals(module.path("status").asText(null))) {
                return null;
            }
            JsonNode result = module.path("result");
            return result.isMissingNode() ? null : result;
        } catch (Exception e) {
            return null;
        }
    }
}
