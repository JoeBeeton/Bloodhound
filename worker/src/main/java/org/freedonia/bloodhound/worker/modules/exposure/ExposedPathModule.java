package org.freedonia.bloodhound.worker.modules.exposure;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.scanmodule.HostUnreachableException;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.common.scanmodule.ScanTier;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.freedonia.bloodhound.worker.modules.common.PayloadSubdomains;
import org.springframework.stereotype.Component;

/**
 * Tier 2: a single host's worth of exposure probes. Only ever dispatched via
 * TargetController's authorization-gated deep scan - never part of the
 * normal Tier 1 scan run.
 *
 * <p>Was Tier 1 until a security review found it ran far more than passive
 * recon unconditionally against every target, including unauthorized
 * COMPETITOR/WATCHLIST ones: ExposedPathFetcher attempts a RabbitMQ
 * guest:guest login, POSTs an etcd "dump every key" range request, probes
 * JDWP/Redis/VNC, and fetches credential-shaped paths
 * (/.aws/credentials, /id_rsa, /actuator/heapdump, Kubernetes/Docker/Jenkins
 * control APIs) - see ScanRunService's own comment on TIER1_MODULE_TYPES.
 * Moved to the same one-host-per-job dispatch scheme PORT_SCAN_DEEP already
 * uses ({@link PayloadSubdomains#singleHost}) rather than the old
 * {@code HostFanOut}-based "every known subdomain in one job" shape -
 * fanning out across hosts now happens via the job queue (one claimable job
 * per host), same reasoning as DeepPortScanModule's own comment.
 */
@Component
public class ExposedPathModule implements ScanModule {

    private final ExposedPathFetcher fetcher;

    public ExposedPathModule() {
        this(new ExposedPathFetcher());
    }

    /** For tests. */
    ExposedPathModule(ExposedPathFetcher fetcher) {
        this.fetcher = fetcher;
    }

    @Override
    public String moduleType() {
        return "EXPOSURE_CHECKS";
    }

    @Override
    public ScanTier tier() {
        return ScanTier.TIER_2;
    }

    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        String hostname = PayloadSubdomains.singleHost(context);
        ExposedPathFetchResult fetched = fetcher.fetch(hostname);
        if (ExposedPathDecisionLogic.isHostUnreachable(fetched)) {
            // Not a plain ScanModuleException: a host serving no web traffic is a scan outcome, and
            // reporting it as a failure left every run of a target with one such subdomain at
            // PARTIAL_FAILURE. NucleiFetcher and ZapScanRunner already report it this way.
            throw new HostUnreachableException(hostname + " is unreachable - exposure probes could not run");
        }
        List<RawFinding> findings = ExposedPathDecisionLogic.decide(hostname, fetched);
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("host", hostname);
        // +2, not +1: the baseline probe plus the homepage fetch EXPOSURE_JS_SOURCE_MAP
        // needs (its own variable number of .map probes isn't counted here, same
        // approximation this field already accepted for the Redis raw-socket probe).
        metadata.put("probesRun", ExposedPathFetcher.CATALOG.size() + 2);
        metadata.put("findingCount", findings.size());
        // Rules whose probes could not be judged this run (a candidate timed out, or the host
        // redirects every path elsewhere) - central-server keeps their open findings instead of
        // resolving them on a run that never really looked. See unevaluatedRules' javadoc.
        Set<String> unevaluated = ExposedPathDecisionLogic.unevaluatedRules(fetched);
        if (!unevaluated.isEmpty()) {
            metadata.put(UnevaluatedRules.METADATA_KEY, List.copyOf(unevaluated));
        }
        return new ModuleResult(findings, metadata);
    }
}
