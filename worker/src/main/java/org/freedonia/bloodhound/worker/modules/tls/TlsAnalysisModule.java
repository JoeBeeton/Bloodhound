package org.freedonia.bloodhound.worker.modules.tls;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.PostQuantumByHost;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.common.scanmodule.ScanTier;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.freedonia.bloodhound.worker.modules.common.HostFanOut;
import org.freedonia.bloodhound.worker.modules.common.PayloadSubdomains;
import org.springframework.stereotype.Component;

/** Scans the target's root hostname plus its known subdomains - see {@link HostFanOut}. */
@Component
public class TlsAnalysisModule implements ScanModule {

    private static final int SUBDOMAIN_CAP = 40;
    private static final int POOL_SIZE = 6;
    private static final long PER_HOST_TIMEOUT_SECONDS = 45;

    private final TlsFetcher fetcher = new TlsFetcher();

    @Override
    public String moduleType() {
        return "TLS_ANALYSIS";
    }

    @Override
    public ScanTier tier() {
        return ScanTier.TIER_1;
    }

    /**
     * postQuantum: the host's post-quantum key-exchange status for
     * {@link PostQuantumByHost#METADATA_KEY}, or null when it is not reported (the weak-suite-only
     * path).
     */
    record HostEvaluation(String hostname, TlsDecisionLogic.Evaluation evaluation, PostQuantumStatus postQuantum) {}

    /** group: the selected hybrid group, for SUPPORTED only. */
    record PostQuantumStatus(PostQuantumByHost.Status status, String group) {}

    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        Instant now = Instant.now();
        HostFanOut.ValueResult<HostEvaluation> result = HostFanOut.runPerHost(
                context.hostname(),
                PayloadSubdomains.from(context),
                SUBDOMAIN_CAP,
                POOL_SIZE,
                PER_HOST_TIMEOUT_SECONDS,
                hostname -> {
                    TlsFetchResult fetched = fetcher.fetch(hostname);
                    return new HostEvaluation(
                            hostname, TlsDecisionLogic.evaluate(hostname, fetched, now), postQuantumStatus(fetched));
                });
        List<RawFinding> findings = new ArrayList<>();
        result.perHostResults().forEach(host -> findings.addAll(host.evaluation().findings()));
        return new ModuleResult(findings, metadata(result.perHostResults(), result.hostsCovered(), result.hostsAttempted()));
    }

    /**
     * Null for the weak-suite-only path (no modern handshake completed, so negotiatedProtocol is
     * null and the TLS 1.3 probe never ran): that host says nothing about post-quantum readiness
     * and counting it as NO_TLS13 would be a guess. A host whose fetch threw is never evaluated at
     * all (HostFanOut omits it).
     */
    static PostQuantumStatus postQuantumStatus(TlsFetchResult r) {
        if (r == null || r.negotiatedProtocol() == null) {
            return null;
        }
        if (!r.tls13Supported()) {
            return new PostQuantumStatus(PostQuantumByHost.Status.NO_TLS13, null);
        }
        PostQuantumKeyExchangeProbe.Result pq = r.postQuantumKeyExchange();
        if (pq == null) {
            return new PostQuantumStatus(PostQuantumByHost.Status.UNKNOWN, null);
        }
        return switch (pq.status()) {
            case SUPPORTED -> new PostQuantumStatus(PostQuantumByHost.Status.SUPPORTED, pq.group());
            case NOT_SUPPORTED -> new PostQuantumStatus(PostQuantumByHost.Status.NOT_SUPPORTED, null);
            case UNKNOWN -> new PostQuantumStatus(PostQuantumByHost.Status.UNKNOWN, null);
        };
    }

    /**
     * A covered host can still have rules it could not evaluate (an inconclusive post-quantum
     * probe); those are listed per host under {@link UnevaluatedRules#BY_HOST_METADATA_KEY} so the
     * host's open findings for them are kept, while other hosts' still resolve.
     *
     * <p>Every evaluated host with a post-quantum status is listed under
     * {@link PostQuantumByHost#METADATA_KEY}, passing hosts included, so central-server can work
     * out a readiness percentage.
     */
    static Map<String, Object> metadata(List<HostEvaluation> evaluations, List<String> hostsCovered, int hostsAttempted) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("hostsCovered", hostsCovered);
        metadata.put("hostsAttempted", hostsAttempted);
        Map<String, List<String>> unevaluatedByHost = new TreeMap<>();
        for (HostEvaluation host : evaluations) {
            if (!host.evaluation().unevaluatedRules().isEmpty()) {
                unevaluatedByHost.put(host.hostname(), List.copyOf(new TreeSet<>(host.evaluation().unevaluatedRules())));
            }
        }
        if (!unevaluatedByHost.isEmpty()) {
            metadata.put(UnevaluatedRules.BY_HOST_METADATA_KEY, unevaluatedByHost);
        }
        Map<String, Map<String, String>> postQuantumByHost = new TreeMap<>();
        for (HostEvaluation host : evaluations) {
            if (host.postQuantum() != null) {
                Map<String, String> entry = new LinkedHashMap<>();
                entry.put(PostQuantumByHost.STATUS_KEY, host.postQuantum().status().name());
                if (host.postQuantum().group() != null) {
                    entry.put(PostQuantumByHost.GROUP_KEY, host.postQuantum().group());
                }
                postQuantumByHost.put(host.hostname(), entry);
            }
        }
        if (!postQuantumByHost.isEmpty()) {
            metadata.put(PostQuantumByHost.METADATA_KEY, postQuantumByHost);
        }
        return metadata;
    }
}
