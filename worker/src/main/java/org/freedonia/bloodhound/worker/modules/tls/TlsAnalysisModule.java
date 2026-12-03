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

    record HostEvaluation(String hostname, TlsDecisionLogic.Evaluation evaluation) {}

    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        Instant now = Instant.now();
        HostFanOut.ValueResult<HostEvaluation> result = HostFanOut.runPerHost(
                context.hostname(),
                PayloadSubdomains.from(context),
                SUBDOMAIN_CAP,
                POOL_SIZE,
                PER_HOST_TIMEOUT_SECONDS,
                hostname -> new HostEvaluation(hostname, TlsDecisionLogic.evaluate(hostname, fetcher.fetch(hostname), now)));
        List<RawFinding> findings = new ArrayList<>();
        result.perHostResults().forEach(host -> findings.addAll(host.evaluation().findings()));
        return new ModuleResult(findings, metadata(result.perHostResults(), result.hostsCovered(), result.hostsAttempted()));
    }

    /**
     * A covered host can still have rules it could not evaluate (an inconclusive post-quantum
     * probe); those are listed per host under {@link UnevaluatedRules#BY_HOST_METADATA_KEY} so the
     * host's open findings for them are kept, while other hosts' still resolve.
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
        return metadata;
    }
}
