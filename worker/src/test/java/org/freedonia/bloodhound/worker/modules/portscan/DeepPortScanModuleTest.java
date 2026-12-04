package org.freedonia.bloodhound.worker.modules.portscan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.junit.jupiter.api.Test;

/** Job-level outcome of the deep scan: when it may report, and when it must fail instead. */
class DeepPortScanModuleTest {

    private static ScanContext contextFor(String host) {
        return new ScanContext(UUID.randomUUID(), "example.com", List.of(), Map.of("host", host));
    }

    private static final class StubNaabu extends NaabuFetcher {
        private final ScanModuleException failure;
        private final List<Integer> ports;
        final List<InetAddress> scanned = new ArrayList<>();

        StubNaabu(ScanModuleException failure) {
            this(failure, List.of());
        }

        StubNaabu(ScanModuleException failure, List<Integer> ports) {
            this.failure = failure;
            this.ports = ports;
        }

        @Override
        public List<Integer> scanOpenPorts(InetAddress address) throws ScanModuleException {
            scanned.add(address);
            if (failure != null) {
                throw failure;
            }
            return ports;
        }
    }

    /** Curated-probe stand-in returning {@code before} on its first call and {@code after} on later ones. */
    private static DeepPortScanModule.CuratedPortProbe probe(List<Integer> before, List<Integer> after) {
        int[] calls = {0};
        return address -> calls[0]++ == 0 ? before : after;
    }

    private static DeepPortScanModule module(StubNaabu naabu, boolean route, DeepPortScanModule.CuratedPortProbe probe) {
        return new DeepPortScanModule(naabu, address -> route, probe);
    }

    private static DeepPortScanModule module(StubNaabu naabu, boolean route) {
        return module(naabu, route, address -> List.of());
    }

    private static List<Integer> range(int from, int toInclusive) {
        return java.util.stream.IntStream.rangeClosed(from, toInclusive).boxed().toList();
    }

    @Test
    void naabuFailureFailsTheJobInsteadOfReportingZeroPorts() {
        StubNaabu naabu = new StubNaabu(new ScanModuleException("naabu exited 1 for 192.0.2.10"));
        DeepPortScanModule module = module(naabu, true);

        assertThatThrownBy(() -> module.execute(contextFor("192.0.2.10")))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("naabu exited 1");
    }

    @Test
    void familyWithoutARouteIsNotScannedAndNoRoutableFamilyFailsTheJob() {
        StubNaabu naabu = new StubNaabu(null);
        DeepPortScanModule module = module(naabu, false);

        assertThatThrownBy(() -> module.execute(contextFor("2001:db8::10")))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("no route")
                .hasMessageContaining("IPv6");
        assertThat(naabu.scanned).isEmpty();
    }

    @Test
    void cleanZeroPortScanReportsTheSurfaceAndTheFamiliesCovered() throws Exception {
        StubNaabu naabu = new StubNaabu(null);
        DeepPortScanModule module = module(naabu, true);

        ModuleResult result = module.execute(contextFor("192.0.2.10"));

        assertThat(result.findings()).extracting(RawFinding::ruleId).containsExactly("NETWORK_FULL_PORT_SURFACE");
        assertThat(result.rawMetadata()).containsEntry("addressFamiliesScanned", List.of("IPv4"));
        assertThat(result.rawMetadata()).doesNotContainKey("addressFamiliesWithoutRoute");
        assertThat(result.findings().get(0).evidence())
                .containsEntry("portRangeScanned", "1-65535")
                .containsEntry("addressFamiliesScanned", List.of("IPv4"))
                .containsEntry("addressFamiliesNotScanned", List.of())
                .containsEntry("scanMethod", "tcp-connect");
    }

    /** The module's own timeouts must fire before the generic 45-minute PORT_SCAN_DEEP job deadline. */
    @Test
    void worstCaseRuntimeStaysInsideTheJobDeadline() {
        assertThat(DeepPortScanModule.worstCaseSeconds()).isLessThan(45 * 60 - 5 * 60);
    }

    @Test
    void routeCheckSendsNothingAndSeesTheLoopbackRoute() {
        // The unroutable case is exercised in production (no IPv6 route in the VPN namespace); a
        // unit test cannot rely on what the build machine's routing table lacks.
        assertThat(DeepPortScanModule.hasRouteTo(InetAddress.ofLiteral("127.0.0.1"))).isTrue();
    }

    /** The production false negative: naabu reports nothing while 443 answers a direct connect. */
    @Test
    void curatedProbeFindsAPortNaabuMissed_failsTheJobInsteadOfReportingAZero() {
        StubNaabu naabu = new StubNaabu(null, List.of());
        DeepPortScanModule module = module(naabu, true, probe(List.of(443), List.of(443)));

        assertThatThrownBy(() -> module.execute(contextFor("192.0.2.10")))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("not trustworthy")
                .hasMessageContaining("naabu missed port(s) [443]");
    }

    @Test
    void portFoundOnlyAfterTheScan_alsoFails() {
        StubNaabu naabu = new StubNaabu(null, List.of(22));
        DeepPortScanModule module = module(naabu, true, probe(List.of(22), List.of(22, 8080)));

        assertThatThrownBy(() -> module.execute(contextFor("192.0.2.10")))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("naabu missed port(s) [8080]");
    }

    @Test
    void portThatStoppedAnsweringDuringTheScan_failsTheJob() {
        StubNaabu naabu = new StubNaabu(null, List.of(443));
        DeepPortScanModule module = module(naabu, true, probe(List.of(443), List.of()));

        assertThatThrownBy(() -> module.execute(contextFor("192.0.2.10")))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("port(s) [443] open before the scan stopped answering");
    }

    @Test
    void agreeingProbeAndScan_reportsTheSurface() throws Exception {
        StubNaabu naabu = new StubNaabu(null, List.of(5432, 40000));
        DeepPortScanModule module = module(naabu, true, probe(List.of(5432), List.of(5432)));

        ModuleResult result = module.execute(contextFor("192.0.2.10"));

        RawFinding summary = result.findings().stream()
                .filter(f -> f.ruleId().equals("NETWORK_FULL_PORT_SURFACE"))
                .findFirst()
                .orElseThrow();
        assertThat(summary.evidence()).containsEntry("ports", List.of(5432, 40000)).containsEntry("portSurfaceEnumerable", true);
        assertThat(result.rawMetadata()).doesNotContainKey("unevaluatedRulesByHost");
    }

    /**
     * An address answering on (nearly) every port: one summary saying the surface is not
     * enumerable, no port list, no per-port findings, per-port rules marked unevaluated for the
     * host so reconciliation neither creates nor resolves thousands of findings. 600 stub ports
     * would also mean 600 zgrab2 identifications if the module tried - it must not.
     */
    @Test
    void acceptEverythingAddress_isReportedAsNotEnumerable() throws Exception {
        StubNaabu naabu = new StubNaabu(null, range(1, 600));
        DeepPortScanModule module = module(naabu, true, address -> TcpConnectPortScanner.CURATED_PORTS);

        ModuleResult result = module.execute(contextFor("192.0.2.10"));

        assertThat(result.findings()).extracting(RawFinding::ruleId).containsExactly("NETWORK_FULL_PORT_SURFACE");
        RawFinding summary = result.findings().get(0);
        assertThat(summary.title()).isEqualTo("Port surface could not be enumerated");
        assertThat(summary.evidence())
                .containsEntry("portSurfaceEnumerable", false)
                .containsEntry("ports", List.of())
                .containsEntry("acceptsConnectionsOnEveryPort", List.of("IPv4"))
                .containsEntry("openPortsSeenBeforeScanStopped", Map.of("IPv4", 600));
        assertThat(summary.description()).contains("accepted a TCP connection on 600 ports").contains("cannot be enumerated");
        assertThat(result.rawMetadata())
                .containsEntry("addressFamiliesAcceptingEveryPort", List.of("IPv4"))
                .containsEntry("unevaluatedRulesByHost", Map.of("192.0.2.10", DeepPortScanDecisionLogic.PER_PORT_RULES));
    }
}
