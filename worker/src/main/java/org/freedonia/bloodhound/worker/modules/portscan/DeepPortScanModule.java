package org.freedonia.bloodhound.worker.modules.portscan;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.common.scanmodule.ScanTier;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.freedonia.bloodhound.worker.modules.common.DualStackResolver;
import org.freedonia.bloodhound.worker.modules.common.PayloadSubdomains;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Tier 2: full-port-range discovery plus best-effort service identification
 * for a single host. Only ever dispatched via TargetController's
 * authorization-gated POST /targets/{id}/scan/deep - never part of the
 * normal Tier 1 scan run.
 *
 * <p>Three permissively-licensed, independently-invoked pieces: {@link
 * NaabuFetcher} (MIT) for the full 1-65535 port sweep, {@link Zgrab2Fetcher}
 * (Apache-2.0) for best-effort service identification on whatever's open,
 * and a hand-written {@link FtpAnonymousChecker} for an anonymous-FTP-login
 * probe specifically (zgrab2 has no such check built in). There's no
 * drop-in for a full protocol-fingerprinting script library or a
 * decades-accumulated service/version signature database - this is an
 * honest, narrower identification pass, not a feature-for-feature port of
 * every capability a heavier commercial-licensed scanner might offer. Port
 * 22 additionally gets a full zgrab2 SSH handshake (not just a banner grab)
 * so {@link SshAlgorithmDecisionLogic} can flag weak KEX/host-key/cipher/MAC
 * algorithms the server is willing to offer - see NETWORK_SSH_WEAK_ALGORITHM_SUPPORTED.
 *
 * <p>ScanRunService#createDeepScan dispatches one job per host (root plus
 * known subdomains, capped) rather than one job carrying every host - so
 * this module just scans the single host named in its own job payload
 * ({@link PayloadSubdomains#singleHost}). Distributing across multiple
 * *hosts* now happens via the job queue's normal FOR UPDATE SKIP LOCKED
 * claiming (spread across however many workers are free), not by looping
 * inside one job on one worker.
 *
 * <p>Dual-stack: resolves one IPv4 and one IPv6 address per host (see
 * {@link DualStackResolver}) and runs the full naabu+zgrab2 pipeline against
 * each independently, roughly doubling this module's cost for a dual-stack
 * host - an accepted tradeoff for actually covering the address family this
 * module previously never scanned at all, rather than leaving Tier 2 as a
 * narrower, IPv4-only pass than Tier 1's light scan.
 */
@Component
public class DeepPortScanModule implements ScanModule {

    private static final Logger log = LoggerFactory.getLogger(DeepPortScanModule.class);

    private static final Set<Integer> HTTP_PORTS = Set.of(80, 8080, 8000, 8888, 3000, 5000, 8081, 9000);
    private static final Set<Integer> HTTPS_PORTS = Set.of(443, 8443);
    private static final int IDENTIFY_POOL_SIZE = 8;
    private static final long PER_PORT_TIMEOUT_SECONDS = 20;
    private static final int FTP_PORT = 21;
    private static final int SSH_PORT = 22;

    /**
     * Service identification runs one zgrab2/probe task per open port, up to
     * PER_PORT_TIMEOUT_SECONDS each on IDENTIFY_POOL_SIZE threads. A host that accepts a TCP
     * connection on every port (some firewalls and tarpits do) would otherwise queue 65535 of
     * them and run into the job deadline; past this many ports the rest are reported open
     * without identification (counted in the job metadata). Worst case: 64 / 8 * 20s, under 3
     * minutes per family - see {@link #worstCaseSeconds()} for the whole-job budget.
     */
    static final int MAX_PORTS_TO_IDENTIFY = 64;

    /** The most address families one host is scanned over (one IPv4 and one IPv6 address). */
    static final int MAX_FAMILIES = 2;

    /**
     * Upper bound on one job's runtime from this module's own timeouts: per family, naabu's hard
     * timeout plus a full identification queue. Must stay below the PORT_SCAN_DEEP job deadline
     * (worker application.yml, 45m) so the module's own, specific timeout error - not the
     * generic "job deadline exceeded" - is what a slow scan reports. Pinned by a unit test.
     */
    static long worstCaseSeconds() {
        long identifySeconds = (long) Math.ceil((double) MAX_PORTS_TO_IDENTIFY / IDENTIFY_POOL_SIZE)
                * PER_PORT_TIMEOUT_SECONDS;
        // Two curated probes per family: 36 ports on 20 threads with a 2s connect timeout each,
        // a few seconds in practice; 30s each is a generous ceiling.
        long curatedProbeSeconds = 2 * 30;
        return MAX_FAMILIES * (curatedProbeSeconds + NaabuFetcher.HARD_TIMEOUT_SECONDS + identifySeconds);
    }

    private final NaabuFetcher naabuFetcher;
    private final RouteChecker routeChecker;
    private final CuratedPortProbe curatedProbe;
    private final Zgrab2Fetcher zgrab2Fetcher = new Zgrab2Fetcher();

    public DeepPortScanModule() {
        this(new NaabuFetcher(), DeepPortScanModule::hasRouteTo, new TcpConnectPortScanner()::scanAddress);
    }

    DeepPortScanModule(NaabuFetcher naabuFetcher, RouteChecker routeChecker, CuratedPortProbe curatedProbe) {
        this.naabuFetcher = naabuFetcher;
        this.routeChecker = routeChecker;
        this.curatedProbe = curatedProbe;
    }

    /**
     * The light scan's curated common ports ({@link TcpConnectPortScanner#CURATED_PORTS}),
     * connect-probed one by one with an ordinary 2s timeout - an independent cross-check on
     * naabu, see {@link #scanFamily}.
     */
    interface CuratedPortProbe {
        List<Integer> openPorts(InetAddress address);
    }

    @Override
    public String moduleType() {
        return "PORT_SCAN_DEEP";
    }

    @Override
    public ScanTier tier() {
        return ScanTier.TIER_2;
    }

    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        String host = PayloadSubdomains.singleHost(context);
        HostScan scan = scanOneHost(host);
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("host", host);
        metadata.put("findingCount", scan.findings().size());
        metadata.put("addressFamiliesScanned", scan.familiesScanned());
        if (!scan.familiesWithoutRoute().isEmpty()) {
            metadata.put("addressFamiliesWithoutRoute", scan.familiesWithoutRoute());
        }
        if (scan.portsNotIdentified() > 0) {
            metadata.put("portsNotIdentified", scan.portsNotIdentified());
        }
        if (!scan.acceptAllOpenPortsSeen().isEmpty()) {
            metadata.put("addressFamiliesAcceptingEveryPort", List.copyOf(scan.acceptAllOpenPortsSeen().keySet()));
            // The per-port rules were not evaluated on this host: leave its open per-port findings
            // alone rather than resolving them because the noise was not reported.
            metadata.put(
                    UnevaluatedRules.BY_HOST_METADATA_KEY, Map.of(host, DeepPortScanDecisionLogic.PER_PORT_RULES));
        }
        return new ModuleResult(scan.findings(), metadata);
    }

    record HostScan(
            List<RawFinding> findings,
            List<String> familiesScanned,
            List<String> familiesWithoutRoute,
            int portsNotIdentified,
            Map<String, Integer> acceptAllOpenPortsSeen) {}

    /**
     * Runs the full naabu-discovery + zgrab2-identification pipeline once
     * per resolved address family (see {@link DualStackResolver}), rather
     * than against a single arbitrarily-picked address - a target exposing a
     * different port surface over IPv6 was previously never scanned at all.
     * Results are merged before deciding; {@link DeepPortScanDecisionLogic}
     * unions address-family evidence for any port found open on both.
     *
     * <p>A family this worker has no route for is skipped and named in the job metadata rather
     * than scanned: the production VPN namespace has no IPv6 route at all, and naabu reports an
     * unroutable address as a clean scan with nothing open (exit 0, no stderr - checked in a
     * production worker), which is the same false "zero open ports" this module must not
     * produce. If no family is routable the job fails, so open findings are left as they are.
     * A naabu failure on any family fails the whole job for the same reason: a one-family result
     * would let central-server resolve findings for ports only the failed family would have seen.
     */
    private HostScan scanOneHost(String hostname) throws ScanModuleException {
        List<PortDetail> allDetails = new ArrayList<>();
        List<String> scanned = new ArrayList<>();
        List<String> withoutRoute = new ArrayList<>();
        Map<String, Integer> acceptAll = new LinkedHashMap<>();
        int notIdentified = 0;
        for (Map.Entry<String, InetAddress> entry : DualStackResolver.resolveOnePerFamily(hostname).entrySet()) {
            String family = entry.getKey();
            InetAddress address = entry.getValue();
            if (!routeChecker.hasRoute(address)) {
                log.warn("no {} route from this worker - {} not port-scanned over {}", family, hostname, family);
                withoutRoute.add(family);
                continue;
            }
            List<Integer> openPorts = scanFamily(hostname, family, address);
            scanned.add(family);
            if (openPorts.size() >= NaabuFetcher.OPEN_PORT_THRESHOLD) {
                // No identification and no per-port findings from this address - see
                // NaabuFetcher.OPEN_PORT_THRESHOLD and DeepPortScanDecisionLogic's summary text.
                acceptAll.put(family, openPorts.size());
                continue;
            }
            String ip = address.getHostAddress();
            List<Integer> toIdentify = openPorts.size() > MAX_PORTS_TO_IDENTIFY
                    ? openPorts.subList(0, MAX_PORTS_TO_IDENTIFY)
                    : openPorts;
            allDetails.addAll(identifyServices(ip, address, family, toIdentify));
            for (int port : openPorts.subList(toIdentify.size(), openPorts.size())) {
                allDetails.add(new PortDetail(port, null, null, null, Map.of(), family));
                notIdentified++;
            }
        }
        if (scanned.isEmpty()) {
            throw new ScanModuleException("no route from this worker to any address of " + hostname + " (families: "
                    + String.join(", ", withoutRoute) + ") - port surface not evaluated");
        }
        DeepPortScanDecisionLogic.ScanCoverage coverage = new DeepPortScanDecisionLogic.ScanCoverage(
                NaabuFetcher.PORT_RANGE, scanned, withoutRoute, "tcp-connect", acceptAll);
        return new HostScan(
                DeepPortScanDecisionLogic.decide(hostname, allDetails, coverage),
                scanned,
                withoutRoute,
                notIdentified,
                acceptAll);
    }

    /**
     * naabu's full-range result for one address, cross-checked. The curated common ports are
     * connect-probed independently, one by one with an ordinary timeout, immediately before and
     * immediately after the naabu run. A full-range scan is only as good as every one of its
     * ~130k probes, and probes can be lost without naabu knowing: packet loss at the shared VPN
     * exit, or a target edge that starts dropping one source after a burst of new connections. In
     * production a full-range run reported zero open ports for an address that had 443 open (a
     * targeted probe found it minutes later) - and a clean zero is worse than a failure, because
     * it resolves open findings. So the result is refused, failing the job (findings neither
     * resolved nor refreshed; the job's normal retries rerun it later, when the loss may have
     * passed), when:
     * <ul>
     *   <li>either probe found a port open that naabu did not report - naabu demonstrably lost
     *       probes, so its silence about the other ~65,500 ports means nothing either; or</li>
     *   <li>a port open in the first probe was not open in the second - the address stopped
     *       answering during the scan (e.g. the source was rate-limited or blocked).</li>
     * </ul>
     * An immediate rerun at a lower rate was considered and rejected: a second full pass doubles a
     * five-minute job, and if the cause is the target throttling this source, rescanning it at once
     * is the worst time to try. Not applied to an accept-everything address, where both probes
     * find every curated port open and naabu stops early by design.
     */
    private List<Integer> scanFamily(String hostname, String family, InetAddress address) throws ScanModuleException {
        Set<Integer> before = new TreeSet<>(curatedProbe.openPorts(address));
        List<Integer> naabuPorts = naabuFetcher.scanOpenPorts(address);
        Set<Integer> after = new TreeSet<>(curatedProbe.openPorts(address));
        log.info("naabu found {} open TCP port(s) on {} ({}); curated probe before {} after {}",
                naabuPorts.size(), hostname, family, before, after);
        if (naabuPorts.size() >= NaabuFetcher.OPEN_PORT_THRESHOLD) {
            return naabuPorts;
        }
        Set<Integer> missed = new TreeSet<>(before);
        missed.addAll(after);
        missed.removeAll(naabuPorts);
        Set<Integer> vanished = new TreeSet<>(before);
        vanished.removeAll(after);
        if (!missed.isEmpty() || !vanished.isEmpty()) {
            throw new ScanModuleException("full-range scan of " + hostname + " (" + family + ") is not trustworthy: "
                    + (missed.isEmpty() ? "" : "naabu missed port(s) " + missed + " that a direct connect probe found open; ")
                    + (vanished.isEmpty() ? "" : "port(s) " + vanished + " open before the scan stopped answering during it; ")
                    + "probes were lost (VPN exit or target-side rate limiting) - port surface not evaluated");
        }
        return naabuPorts;
    }

    /** Whether the kernel has a route to an address - see {@link #hasRouteTo}. */
    interface RouteChecker {
        boolean hasRoute(InetAddress address);
    }

    /**
     * Connecting a UDP socket sends nothing; it only makes the kernel pick a route, failing with
     * "Network is unreachable" (or "Unsupported address type" with IPv6 disabled) when there is
     * none. Not a reachability test of the host - just "could a connect scan leave this box".
     */
    static boolean hasRouteTo(InetAddress address) {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.connect(new InetSocketAddress(address, 9));
            return true;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    private List<PortDetail> identifyServices(String ip, InetAddress address, String family, List<Integer> openPorts) {
        if (openPorts.isEmpty()) {
            return List.of();
        }
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(IDENTIFY_POOL_SIZE, openPorts.size()));
        try {
            List<Future<PortDetail>> futures = new ArrayList<>();
            for (int port : openPorts) {
                futures.add(pool.submit(() -> identifyOne(ip, address, family, port)));
            }
            List<PortDetail> details = new ArrayList<>();
            for (int i = 0; i < futures.size(); i++) {
                int port = openPorts.get(i);
                try {
                    details.add(futures.get(i).get(PER_PORT_TIMEOUT_SECONDS, TimeUnit.SECONDS));
                } catch (Exception e) {
                    log.debug("service identification for {}:{} skipped: {}", ip, port, e.getMessage());
                    details.add(new PortDetail(port, null, null, null, Map.of(), family));
                }
            }
            return details;
        } finally {
            pool.shutdownNow();
        }
    }

    private PortDetail identifyOne(String ip, InetAddress address, String family, int port) {
        String serviceName = null;
        String serviceProduct = null;
        String serviceVersion = null;

        try {
            if (HTTP_PORTS.contains(port) || HTTPS_PORTS.contains(port)) {
                boolean tls = HTTPS_PORTS.contains(port);
                var server = Zgrab2JsonParser.parseHttpServerHeader(zgrab2Fetcher.httpJson(ip, port, tls));
                if (server.isPresent()) {
                    var guess = BannerDecisionLogic.fromHttpServerHeader(server.get());
                    serviceName = guess.name();
                    serviceProduct = guess.product();
                    serviceVersion = guess.version();
                } else {
                    serviceName = tls ? "https" : "http";
                }
            } else {
                var banner = Zgrab2JsonParser.parseBannerText(zgrab2Fetcher.bannerJson(ip, port));
                if (banner.isPresent()) {
                    var guess = BannerDecisionLogic.fromBanner(banner.get());
                    serviceName = guess.name();
                    serviceProduct = guess.product();
                    serviceVersion = guess.version();
                }
            }
        } catch (ScanModuleException e) {
            log.debug("zgrab2 identification of {}:{} failed: {}", ip, port, e.getMessage());
        }

        Map<String, String> scriptOutputs = new LinkedHashMap<>();
        if (port == FTP_PORT) {
            String anon = FtpAnonymousChecker.checkAnonymousLogin(address);
            if (anon != null) {
                scriptOutputs.put("ftp-anon", anon);
            }
        } else if (port == SSH_PORT) {
            try {
                var algorithms = Zgrab2JsonParser.parseSshAlgorithms(zgrab2Fetcher.sshJson(ip, port));
                if (algorithms.isPresent()) {
                    // The full server offer, for NETWORK_SSH_NO_POST_QUANTUM_KEY_EXCHANGE.
                    if (!algorithms.get().kexAlgorithms().isEmpty()) {
                        scriptOutputs.put("ssh-kex", String.join(", ", algorithms.get().kexAlgorithms()));
                    }
                    var weak = SshAlgorithmDecisionLogic.findWeak(algorithms.get());
                    if (!weak.isEmpty()) {
                        scriptOutputs.put("ssh-weak-kex", String.join(", ", weak.kex()));
                        scriptOutputs.put("ssh-weak-hostkey", String.join(", ", weak.hostKey()));
                        scriptOutputs.put("ssh-weak-cipher", String.join(", ", weak.ciphers()));
                        scriptOutputs.put("ssh-weak-mac", String.join(", ", weak.macs()));
                    }
                }
            } catch (ScanModuleException e) {
                log.debug("SSH algorithm check for {}:{} failed: {}", ip, port, e.getMessage());
            }
        } else if (SmbRpcConfirmationProbe.CONFIRMABLE_PORTS.contains(port)) {
            // zgrab2's generic banner probe above never gets a positive ID here - SMB/RPC don't
            // send an unprompted banner - so without this, DeepPortScanDecisionLogic would raise
            // NETWORK_SMB_NETBIOS_EXPOSED (CRITICAL) from the bare open port alone, same gap
            // PortScanDecisionLogic's own SMB_NETBIOS_RPC_PORTS doc covers for the Tier 1 light scan.
            scriptOutputs.put("smb-rpc-confirmed", String.valueOf(SmbRpcConfirmationProbe.confirm(address, port)));
        }

        return new PortDetail(port, serviceName, serviceProduct, serviceVersion, scriptOutputs, family);
    }
}
