package org.freedonia.bloodhound.worker.modules.portscan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.junit.jupiter.api.Test;

/**
 * Failure handling with real {@code sh} processes standing in for naabu (same approach as
 * ExternalCliSubdomainSourceTest): process lifecycle is what is under test, and a mock cannot
 * reproduce a child that waits on stdin, exits non-zero or never exits. The address reaches the
 * script as {@code $1}, never spliced into the script text.
 */
class NaabuFetcherTest {

    private static final InetAddress IP = InetAddress.ofLiteral("192.0.2.10");

    private static NaabuFetcher fake(String script, long timeoutSeconds) {
        return new NaabuFetcher(ip -> List.of("sh", "-c", script, "sh", ip), timeoutSeconds);
    }

    private static String line(String ip, int port) {
        return "{\"ip\":\"" + ip + "\",\"port\":" + port + ",\"protocol\":\"tcp\",\"tls\":false}";
    }

    @Test
    void commandRunsConnectScanWithoutStdinOrHostDiscovery() {
        List<String> command = NaabuFetcher.command("192.0.2.10");

        assertThat(command.get(0)).isEqualTo("naabu");
        assertThat(command).containsSubsequence("-host", "192.0.2.10");
        assertThat(command).containsSubsequence("-p", "1-65535");
        assertThat(command).containsSubsequence("-scan-type", "c");
        assertThat(command).contains("-no-stdin", "-Pn", "-json", "-silent", "-no-color", "-duc");
        assertThat(command).containsSubsequence("-port-threshold", String.valueOf(NaabuFetcher.OPEN_PORT_THRESHOLD));
    }

    /**
     * naabu's -timeout is a goflags duration whose bare-number unit is SECONDS, despite its help
     * text saying milliseconds: "-timeout 1500" meant 25 minutes per connect, so every probe of a
     * silently-dropped port waited for the kernel's own SYN give-up (~127s) and no real host ever
     * finished. The value must always carry an explicit unit.
     */
    @Test
    void probeTimeoutCarriesAnExplicitUnit() {
        List<String> command = NaabuFetcher.command("192.0.2.10");
        String timeout = command.get(command.indexOf("-timeout") + 1);

        assertThat(timeout).matches("\\d+ms");
        assertThat(Integer.parseInt(timeout.replace("ms", ""))).isBetween(1000, 3000);
    }

    @Test
    void cleanExitReturnsParsedPorts() throws Exception {
        String script = "printf '%s\\n' '" + line("192.0.2.10", 443) + "' '" + line("192.0.2.10", 22) + "' '"
                + line("192.0.2.10", 22) + "'";

        assertThat(fake(script, 10).scanOpenPorts(IP)).containsExactly(22, 443);
    }

    @Test
    void cleanExitWithNoOutputIsAGenuineZero() throws Exception {
        assertThat(fake("exit 0", 10).scanOpenPorts(IP)).isEmpty();
    }

    /** The production failure: naabu's input-read timeout, exit 1, nothing on stdout. */
    @Test
    void nonZeroExitWithNoOutputFailsWithTheStderrReason() {
        String script = "printf '[\\033[1;31mFTL\\033[0m] Could not run enumeration: Timeout\\n' >&2; exit 1";

        assertThatThrownBy(() -> fake(script, 10).scanOpenPorts(IP))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("naabu exited 1 for 192.0.2.10")
                .hasMessageContaining("[FTL] Could not run enumeration: Timeout")
                .hasMessageNotContaining("\u001B");
    }

    @Test
    void nonZeroExitAfterSomePortsStillFails() {
        String script = "printf '%s\\n' '" + line("192.0.2.10", 80) + "'; exit 2";

        assertThatThrownBy(() -> fake(script, 10).scanOpenPorts(IP))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("naabu exited 2");
    }

    @Test
    void fatalMessageWithZeroExitFails() {
        String script = "echo '[FTL] Could not run enumeration: no valid ipv4 or ipv6 targets were found' >&2; exit 0";

        assertThatThrownBy(() -> fake(script, 10).scanOpenPorts(IP))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("fatal error")
                .hasMessageContaining("no valid ipv4 or ipv6 targets");
    }

    /**
     * The trailing command makes every shell run sleep as a child. A bare "sleep 60" is exec'd in
     * place by bash but forked by dash (CI's sh), where killing only the shell left sleep holding
     * stdout open and the read blocked for the full minute.
     */
    @Test
    void timeoutKillsTheProcessAndFails() {
        long start = System.nanoTime();

        assertThatThrownBy(() -> fake("sleep 60; exit 0", 2).scanOpenPorts(IP))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("exceeded the hard 2s timeout");

        assertThat((System.nanoTime() - start) / 1_000_000).isLessThan(20_000);
    }

    /** Regression for the root cause: a child that reads stdin to EOF must get EOF immediately. */
    @Test
    void stdinIsClosedSoAChildReadingItDoesNotHang() throws Exception {
        String script = "cat >/dev/null; printf '%s\\n' '" + line("192.0.2.10", 8443) + "'";

        assertThat(fake(script, 10).scanOpenPorts(IP)).containsExactly(8443);
    }

    @Test
    void stderrCaptureIsBounded() {
        // ~2MB of stderr, then a final line that must survive in the message.
        String script = "i=0; while [ $i -lt 2000 ]; do head -c 1000 /dev/zero | tr '\\0' 'x' >&2; i=$((i+1)); done;"
                + " echo; echo 'last words' >&2; exit 3";

        assertThatThrownBy(() -> fake(script, 30).scanOpenPorts(IP))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("naabu exited 3")
                .hasMessageEndingWith("last words")
                .satisfies(e -> assertThat(e.getMessage().length()).isLessThan(1300));
    }

    @Test
    void addressMustBeAPlainLiteral() throws Exception {
        assertThat(NaabuFetcher.requireIpLiteral(InetAddress.ofLiteral("192.0.2.10"))).isEqualTo("192.0.2.10");
        assertThat(NaabuFetcher.requireIpLiteral(InetAddress.ofLiteral("2001:db8::1"))).isEqualTo("2001:db8:0:0:0:0:0:1");
        // A scoped address carries "%<scope>" - not something to hand to naabu.
        InetAddress scoped = Inet6Address.getByAddress(null, InetAddress.ofLiteral("fe80::1").getAddress(), 2);
        assertThatThrownBy(() -> NaabuFetcher.requireIpLiteral(scoped)).isInstanceOf(ScanModuleException.class);
    }

    @Test
    void streamedOutputSkipsOtherAddressesBadPortsAndOverlongLines() throws Exception {
        String output = String.join("\n",
                line("192.0.2.10", 22),
                line("198.51.100.7", 23),
                "{\"ip\":\"192.0.2.10\",\"port\":0}",
                "{\"ip\":\"192.0.2.10\",\"port\":70000}",
                "{\"ip\":\"192.0.2.10\",\"port\":\"25\"}",
                "{\"ip\":\"192.0.2.10\",\"port\":110,\"pad\":\"" + "y".repeat(5000) + "\"}",
                line("192.0.2.10", 80));

        NaabuFetcher.StdoutResult result = NaabuFetcher.readPorts(
                new ByteArrayInputStream(output.getBytes(StandardCharsets.UTF_8)), IP);

        assertThat(result.overflowed()).isFalse();
        assertThat(result.ports()).containsExactly(22, 80);
    }
}
