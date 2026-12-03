package org.freedonia.bloodhound.worker.modules.portscan;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** Fixtures below are real zgrab2 v1.0.0 output captured against live hosts, not hand-guessed. */
class Zgrab2JsonParserTest {

    /** Captured live against github.com:22 - a fully modern, no-weak-algorithm SSH configuration. */
    private static final String REAL_SSH_SUCCESS_JSON =
            """
            {"ip":"4.208.26.197","domain":"github.com","data":{"ssh":{"status":"success","protocol":"ssh","port":22,\
            "result":{"server_id":{"raw":"SSH-2.0-e7b94b6","version":"2.0","software":"e7b94b6"},\
            "server_key_exchange":{"kex_algorithms":["curve25519-sha256","curve25519-sha256@libssh.org",\
            "ecdh-sha2-nistp256","diffie-hellman-group-exchange-sha256"],\
            "host_key_algorithms":["ssh-ed25519","ecdsa-sha2-nistp256","rsa-sha2-512","rsa-sha2-256"],\
            "client_to_server_ciphers":["chacha20-poly1305@openssh.com","aes256-gcm@openssh.com","aes256-ctr"],\
            "server_to_client_ciphers":["chacha20-poly1305@openssh.com","aes256-gcm@openssh.com","aes256-ctr"],\
            "client_to_server_macs":["hmac-sha2-512-etm@openssh.com","hmac-sha2-256-etm@openssh.com"],\
            "server_to_client_macs":["hmac-sha2-512-etm@openssh.com","hmac-sha2-256-etm@openssh.com"]}},\
            "timestamp":"2026-10-14T17:19:50Z"}}}""";

    @Test
    void parsesSshAlgorithms_realModernConfig() {
        Zgrab2JsonParser.SshAlgorithms algorithms = Zgrab2JsonParser.parseSshAlgorithms(REAL_SSH_SUCCESS_JSON).orElseThrow();

        assertThat(algorithms.kexAlgorithms()).contains("curve25519-sha256", "diffie-hellman-group-exchange-sha256");
        assertThat(algorithms.hostKeyAlgorithms()).contains("ssh-ed25519", "rsa-sha2-512");
        assertThat(algorithms.ciphers()).contains("chacha20-poly1305@openssh.com", "aes256-ctr");
        assertThat(algorithms.macs()).contains("hmac-sha2-512-etm@openssh.com");
    }

    @Test
    void sshAlgorithms_unionsClientToServerAndServerToClientDirections() {
        String json = """
                {"ip":"1.2.3.4","data":{"ssh":{"status":"success","result":{"server_key_exchange":{\
                "kex_algorithms":[],"host_key_algorithms":[],\
                "client_to_server_ciphers":["aes256-ctr"],"server_to_client_ciphers":["aes128-cbc"],\
                "client_to_server_macs":["hmac-sha2-256"],"server_to_client_macs":["hmac-md5"]}}}}}""";

        Zgrab2JsonParser.SshAlgorithms algorithms = Zgrab2JsonParser.parseSshAlgorithms(json).orElseThrow();

        assertThat(algorithms.ciphers()).containsExactlyInAnyOrder("aes256-ctr", "aes128-cbc");
        assertThat(algorithms.macs()).containsExactlyInAnyOrder("hmac-sha2-256", "hmac-md5");
    }

    /** zgrab2-shaped SSH output with the given lists (both cipher/MAC directions identical), JSON-escaped by Jackson. */
    private static String sshJson(List<String> kex, List<String> hostKey, List<String> ciphers, List<String> macs)
            throws Exception {
        Map<String, Object> keyExchange = Map.of(
                "kex_algorithms", kex,
                "host_key_algorithms", hostKey,
                "client_to_server_ciphers", ciphers,
                "server_to_client_ciphers", ciphers,
                "client_to_server_macs", macs,
                "server_to_client_macs", macs);
        return new ObjectMapper().writeValueAsString(Map.of(
                "ip", "192.0.2.1",
                "data", Map.of("ssh", Map.of("status", "success", "result", Map.of("server_key_exchange", keyExchange)))));
    }

    @Test
    void sshAlgorithms_realWorldListsPassThroughUnchanged() throws Exception {
        List<String> kex = List.of(
                "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256", "curve25519-sha256",
                "curve25519-sha256@libssh.org", "diffie-hellman-group14-sha256", "kex-strict-s-v00@openssh.com");
        List<String> hostKey = List.of("ssh-ed25519", "rsa-sha2-512", "ssh-ed25519-cert-v01@openssh.com");
        List<String> ciphers = List.of("chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes128-cbc");
        List<String> macs = List.of("hmac-sha2-256-etm@openssh.com", "umac-128@openssh.com", "hmac-sha1-96");

        var algorithms = Zgrab2JsonParser.parseSshAlgorithms(sshJson(kex, hostKey, ciphers, macs)).orElseThrow();

        assertThat(algorithms.kexAlgorithms()).containsExactlyElementsOf(kex);
        assertThat(algorithms.hostKeyAlgorithms()).containsExactlyElementsOf(hostKey);
        assertThat(algorithms.ciphers()).containsExactlyElementsOf(ciphers);
        assertThat(algorithms.macs()).containsExactlyElementsOf(macs);
    }

    @Test
    void sshAlgorithms_namesWithMarkupSpacesOrControlCharactersDropped() throws Exception {
        List<String> hostile = List.of(
                "<script>alert(1)</script>", "evil cbc", "aes128-cbc\n<b>x</b>", "tab\tname", "nul\u0000name",
                "quote\"name", "", "caf\u00e9-cbc");
        List<String> withValid = new java.util.ArrayList<>(hostile);
        withValid.add("aes128-ctr");

        var algorithms = Zgrab2JsonParser.parseSshAlgorithms(sshJson(withValid, withValid, withValid, withValid))
                .orElseThrow();

        assertThat(algorithms.kexAlgorithms()).containsExactly("aes128-ctr");
        assertThat(algorithms.hostKeyAlgorithms()).containsExactly("aes128-ctr");
        assertThat(algorithms.ciphers()).containsExactly("aes128-ctr");
        assertThat(algorithms.macs()).containsExactly("aes128-ctr");
    }

    @Test
    void sshAlgorithms_64CharacterNameKept_65CharacterNameDropped() throws Exception {
        String name64 = "a".repeat(60) + "-cbc";
        String name65 = "a".repeat(61) + "-cbc";
        assertThat(name64).hasSize(64);
        assertThat(name65).hasSize(65);

        var algorithms = Zgrab2JsonParser.parseSshAlgorithms(
                sshJson(List.of(name64, name65), List.of(name65), List.of(name65, name64), List.of(name64)))
                .orElseThrow();

        assertThat(algorithms.kexAlgorithms()).containsExactly(name64);
        assertThat(algorithms.hostKeyAlgorithms()).isEmpty();
        assertThat(algorithms.ciphers()).containsExactly(name64);
        assertThat(algorithms.macs()).containsExactly(name64);
    }

    @Test
    void sshAlgorithms_30KilobyteNameDropped() throws Exception {
        String huge = "x".repeat(30 * 1024) + "-cbc";

        var algorithms = Zgrab2JsonParser.parseSshAlgorithms(
                sshJson(List.of(huge, "curve25519-sha256"), List.of(huge), List.of(huge), List.of(huge)))
                .orElseThrow();

        assertThat(algorithms.kexAlgorithms()).containsExactly("curve25519-sha256");
        assertThat(algorithms.hostKeyAlgorithms()).isEmpty();
        assertThat(algorithms.ciphers()).isEmpty();
        assertThat(algorithms.macs()).isEmpty();
    }

    @Test
    void sshAlgorithms_listLongerThanCapCutToCap() throws Exception {
        int cap = Zgrab2JsonParser.SSH_ALGORITHM_LIST_MAX_ENTRIES;
        List<String> many = IntStream.range(0, cap + 50).mapToObj(i -> "algo" + i + "-cbc").toList();

        var algorithms = Zgrab2JsonParser.parseSshAlgorithms(sshJson(many, many, many, many)).orElseThrow();

        assertThat(algorithms.kexAlgorithms()).containsExactlyElementsOf(many.subList(0, cap));
        assertThat(algorithms.hostKeyAlgorithms()).containsExactlyElementsOf(many.subList(0, cap));
        assertThat(algorithms.ciphers()).containsExactlyElementsOf(many.subList(0, cap));
        assertThat(algorithms.macs()).containsExactlyElementsOf(many.subList(0, cap));
    }

    @Test
    void sshAlgorithms_hostileNamesContainingWeakMarkersNoLongerFlaggedWeak() throws Exception {
        var algorithms = Zgrab2JsonParser.parseSshAlgorithms(sshJson(
                        List.of(), List.of(),
                        List.of("<script>cbc", "evil cbc", "aes128-cbc", "aes256-gcm@openssh.com"),
                        List.of("<b>md5</b>", "hmac-sha1-96")))
                .orElseThrow();

        var weak = SshAlgorithmDecisionLogic.findWeak(algorithms);

        assertThat(weak.ciphers()).containsExactly("aes128-cbc");
        assertThat(weak.macs()).containsExactly("hmac-sha1-96");
    }

    @Test
    void sshConnectionFailureYieldsEmpty() {
        String json = """
                {"ip":"1.2.3.4","data":{"ssh":{"status":"connection-timeout","protocol":"ssh","port":22,\
                "error":"dial context failed"}}}""";

        assertThat(Zgrab2JsonParser.parseSshAlgorithms(json)).isEmpty();
    }

    @Test
    void sshMalformedJsonYieldsEmptyRatherThanThrowing() {
        assertThat(Zgrab2JsonParser.parseSshAlgorithms("not json")).isEmpty();
        assertThat(Zgrab2JsonParser.parseSshAlgorithms(null)).isEmpty();
    }

    @Test
    void parsesSuccessfulSshBanner() {
        String json = """
                {"ip":"45.33.32.156","data":{"banner":{"status":"success","protocol":"banner","port":22,\
                "result":{"banner":"SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13\\r\\nProtocol mismatch.\\n","length":63},\
                "timestamp":"2026-08-25T11:17:49+01:00"}}}""";

        assertThat(Zgrab2JsonParser.parseBannerText(json).orElseThrow())
                .startsWith("SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13");
    }

    @Test
    void bannerConnectionFailureYieldsEmpty() {
        String json = """
                {"ip":"45.33.32.156","data":{"banner":{"status":"connection-timeout","protocol":"banner","port":12345,\
                "timestamp":"2026-08-25T11:18:10+01:00","error":"failed to connect to 45.33.32.156: dial context failed"}}}""";

        assertThat(Zgrab2JsonParser.parseBannerText(json)).isEmpty();
    }

    @Test
    void parsesHttpServerHeader() {
        String json = """
                {"ip":"45.33.32.156","domain":"example.com","data":{"http":{"status":"success","protocol":"http",\
                "port":80,"result":{"response":{"status_line":"200 OK","status_code":200,\
                "headers":{"server":["Apache/2.4.7 (Ubuntu)"],"content_type":["text/html"]}}},\
                "timestamp":"2026-08-25T11:18:00+01:00"}}}""";

        assertThat(Zgrab2JsonParser.parseHttpServerHeader(json)).contains("Apache/2.4.7 (Ubuntu)");
    }

    @Test
    void httpWithNoServerHeaderYieldsEmpty() {
        String json = """
                {"ip":"1.2.3.4","data":{"http":{"status":"success","protocol":"http","port":80,\
                "result":{"response":{"status_line":"200 OK","status_code":200,"headers":{}}}}}}""";

        assertThat(Zgrab2JsonParser.parseHttpServerHeader(json)).isEmpty();
    }

    @Test
    void malformedJsonYieldsEmptyRatherThanThrowing() {
        assertThat(Zgrab2JsonParser.parseBannerText("not json")).isEmpty();
        assertThat(Zgrab2JsonParser.parseHttpServerHeader("")).isEmpty();
        assertThat(Zgrab2JsonParser.parseBannerText(null)).isEmpty();
    }

    // --- Server-chosen banner / Server header text (sanitizeServerText) ---

    private static String bannerJson(String banner) throws Exception {
        return new ObjectMapper().writeValueAsString(Map.of("ip", "192.0.2.1", "data", Map.of("banner",
                Map.of("status", "success", "protocol", "banner", "result", Map.of("banner", banner)))));
    }

    private static String httpJson(String server) throws Exception {
        return new ObjectMapper().writeValueAsString(Map.of("ip", "192.0.2.1", "data", Map.of("http",
                Map.of("status", "success", "protocol", "http",
                        "result", Map.of("response", Map.of("headers", Map.of("server", List.of(server))))))));
    }

    @Test
    void normalSshBanner_isStoredUnchanged_andParsesAsBefore() throws Exception {
        String banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13";

        String parsed = Zgrab2JsonParser.parseBannerText(bannerJson(banner)).orElseThrow();

        assertThat(parsed).isEqualTo(banner);
        assertThat(BannerDecisionLogic.fromBanner(parsed)).isEqualTo(BannerDecisionLogic.fromBanner(banner));
        assertThat(BannerDecisionLogic.fromBanner(parsed))
                .isEqualTo(new BannerDecisionLogic.ServiceGuess("ssh", banner, "9.6p1"));
    }

    @Test
    void sshBannerWithTrailingCrLf_isStoredWithoutIt() throws Exception {
        String parsed = Zgrab2JsonParser.parseBannerText(bannerJson("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"))
                .orElseThrow();

        assertThat(parsed).isEqualTo("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13");
    }

    @Test
    void normalServerHeaders_areStoredUnchanged_andSplitAsBefore() throws Exception {
        for (String header : List.of("nginx/1.24.0", "Apache/2.4.58 (Ubuntu)")) {
            String parsed = Zgrab2JsonParser.parseHttpServerHeader(httpJson(header)).orElseThrow();

            assertThat(parsed).isEqualTo(header);
            assertThat(BannerDecisionLogic.fromHttpServerHeader(parsed))
                    .isEqualTo(BannerDecisionLogic.fromHttpServerHeader(header));
        }
        assertThat(BannerDecisionLogic.fromHttpServerHeader(
                        Zgrab2JsonParser.parseHttpServerHeader(httpJson("nginx/1.24.0")).orElseThrow()))
                .isEqualTo(new BannerDecisionLogic.ServiceGuess("http", "nginx", "1.24.0"));
        assertThat(BannerDecisionLogic.fromHttpServerHeader(
                        Zgrab2JsonParser.parseHttpServerHeader(httpJson("Apache/2.4.58 (Ubuntu)")).orElseThrow()))
                .isEqualTo(new BannerDecisionLogic.ServiceGuess("http", "Apache", "2.4.58 (Ubuntu)"));
    }

    @Test
    void controlCharactersAndEscapeSequences_areReplacedWithSingleSpaces() throws Exception {
        String hostile = "SSH-2.0-OpenSSH_9.6p1\r\n\t\u0000\u001b[31mRED\u001b[0m\u007f end";

        String parsed = Zgrab2JsonParser.parseBannerText(bannerJson(hostile)).orElseThrow();

        assertThat(parsed).isEqualTo("SSH-2.0-OpenSSH_9.6p1 [31mRED [0m end");
        assertThat(parsed.chars()).allMatch(c -> c >= 0x20 && c <= 0x7E);
        assertThat(BannerDecisionLogic.fromBanner(parsed).version()).isEqualTo("9.6p1");
    }

    @Test
    void serverHeaderWithControlCharacters_isSanitised_andStillSplit() throws Exception {
        String parsed = Zgrab2JsonParser.parseHttpServerHeader(httpJson("nginx/1.24.0\r\nSet-Cookie: x=1"))
                .orElseThrow();

        assertThat(parsed).isEqualTo("nginx/1.24.0 Set-Cookie: x=1");
        assertThat(BannerDecisionLogic.fromHttpServerHeader(parsed).product()).isEqualTo("nginx");
    }

    @Test
    void nonAsciiCharacters_areReplaced() throws Exception {
        // Accented letter, right-to-left override, a supplementary-plane character (surrogate pair).
        String parsed = Zgrab2JsonParser.parseBannerText(bannerJson("caf\u00e9 \u202eabc \uD83D\uDE00 x"))
                .orElseThrow();

        assertThat(parsed).isEqualTo("caf abc x");
    }

    @Test
    void megabyteBanner_isCutToTheCap_withAVisibleMarker() throws Exception {
        String parsed = Zgrab2JsonParser.parseBannerText(bannerJson("SSH-2.0-" + "A".repeat(1_000_000)))
                .orElseThrow();

        assertThat(parsed).hasSize(Zgrab2JsonParser.MAX_SERVER_TEXT_CHARS)
                .startsWith("SSH-2.0-AAAA")
                .endsWith(Zgrab2JsonParser.TRUNCATION_MARKER);
    }

    @Test
    void megabyteServerHeader_isCutToTheCap() throws Exception {
        String parsed = Zgrab2JsonParser.parseHttpServerHeader(
                        httpJson("a".repeat(500_000) + "/" + "b".repeat(500_000) + "\nx"))
                .orElseThrow();

        assertThat(parsed.length()).isLessThanOrEqualTo(Zgrab2JsonParser.MAX_SERVER_TEXT_CHARS);
        assertThat(parsed).endsWith(Zgrab2JsonParser.TRUNCATION_MARKER);
    }

    @Test
    void textExactlyAtTheCap_isKeptWhole_evenWithTrailingWhitespace() {
        String atCap = "x".repeat(Zgrab2JsonParser.MAX_SERVER_TEXT_CHARS);

        assertThat(Zgrab2JsonParser.sanitizeServerText(atCap + "\r\n   ")).isEqualTo(atCap);
        assertThat(Zgrab2JsonParser.sanitizeServerText(atCap + " y"))
                .hasSize(Zgrab2JsonParser.MAX_SERVER_TEXT_CHARS)
                .endsWith("x" + Zgrab2JsonParser.TRUNCATION_MARKER);
    }

    @Test
    void truncation_doesNotLeaveASpaceBeforeTheMarker() {
        int keep = Zgrab2JsonParser.MAX_SERVER_TEXT_CHARS - Zgrab2JsonParser.TRUNCATION_MARKER.length();
        String text = "x".repeat(keep - 1) + " " + "y".repeat(50);

        assertThat(Zgrab2JsonParser.sanitizeServerText(text))
                .isEqualTo("x".repeat(keep - 1) + Zgrab2JsonParser.TRUNCATION_MARKER);
    }

    @Test
    void bannerOfOnlyControlCharacters_yieldsNoBannerAtAll() throws Exception {
        assertThat(Zgrab2JsonParser.parseBannerText(bannerJson("\r\n\t\u0000\u001b\u0007 \u00a0"))).isEmpty();
        assertThat(Zgrab2JsonParser.parseHttpServerHeader(httpJson("\u0000\u0000\r\n"))).isEmpty();
    }

    @Test
    void markup_isPreservedAsPlainCharacters() throws Exception {
        String banner = "220 <script>alert('x')</script> & \"FTP\"";

        String parsed = Zgrab2JsonParser.parseBannerText(bannerJson(banner)).orElseThrow();

        assertThat(parsed).isEqualTo("220 <script>alert('x')</script> & \"FTP\"");
        assertThat(BannerDecisionLogic.fromBanner(parsed).name()).isEqualTo("ftp");
    }

    @Test
    void sanitizeServerText_nullYieldsEmpty() {
        assertThat(Zgrab2JsonParser.sanitizeServerText(null)).isEmpty();
    }
}
