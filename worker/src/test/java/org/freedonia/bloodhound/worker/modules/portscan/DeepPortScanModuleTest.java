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
        final List<InetAddress> scanned = new ArrayList<>();

        StubNaabu(ScanModuleException failure) {
            this.failure = failure;
        }

        @Override
        public List<Integer> scanOpenPorts(InetAddress address) throws ScanModuleException {
            scanned.add(address);
            if (failure != null) {
                throw failure;
            }
            return List.of();
        }
    }

    @Test
    void naabuFailureFailsTheJobInsteadOfReportingZeroPorts() {
        StubNaabu naabu = new StubNaabu(new ScanModuleException("naabu exited 1 for 192.0.2.10"));
        DeepPortScanModule module = new DeepPortScanModule(naabu, address -> true);

        assertThatThrownBy(() -> module.execute(contextFor("192.0.2.10")))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("naabu exited 1");
    }

    @Test
    void familyWithoutARouteIsNotScannedAndNoRoutableFamilyFailsTheJob() {
        StubNaabu naabu = new StubNaabu(null);
        DeepPortScanModule module = new DeepPortScanModule(naabu, address -> false);

        assertThatThrownBy(() -> module.execute(contextFor("2001:db8::10")))
                .isInstanceOf(ScanModuleException.class)
                .hasMessageContaining("no route")
                .hasMessageContaining("IPv6");
        assertThat(naabu.scanned).isEmpty();
    }

    @Test
    void cleanZeroPortScanReportsTheSurfaceAndTheFamiliesCovered() throws Exception {
        StubNaabu naabu = new StubNaabu(null);
        DeepPortScanModule module = new DeepPortScanModule(naabu, address -> true);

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
}
