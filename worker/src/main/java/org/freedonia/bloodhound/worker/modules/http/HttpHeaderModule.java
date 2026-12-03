package org.freedonia.bloodhound.worker.modules.http;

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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Scans the target's root hostname plus its known subdomains (see
 * {@link HostFanOut}) - a target's apex can have no A/AAAA record at all
 * while its real web presence lives entirely on subdomains, so checking only
 * the apex would silently find nothing in that case.
 */
@Component
public class HttpHeaderModule implements ScanModule {

    private static final Logger log = LoggerFactory.getLogger(HttpHeaderModule.class);

    private static final int SUBDOMAIN_CAP = 40;
    private static final int POOL_SIZE = 8;
    private static final long PER_HOST_TIMEOUT_SECONDS = 30;

    private final HttpHeaderFetcher fetcher = new HttpHeaderFetcher();

    @Override
    public String moduleType() {
        return "HTTP_HEADERS";
    }

    @Override
    public ScanTier tier() {
        return ScanTier.TIER_1;
    }

    private record HostEvaluation(String hostname, HttpHeaderParser.Evaluation evaluation) {}

    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        HostFanOut.ValueResult<HostEvaluation> result = HostFanOut.runPerHost(
                context.hostname(),
                PayloadSubdomains.from(context),
                SUBDOMAIN_CAP,
                POOL_SIZE,
                PER_HOST_TIMEOUT_SECONDS,
                hostname -> new HostEvaluation(
                        hostname, HttpHeaderParser.evaluate(hostname, fetcher.fetch(hostname, context.hostname()))));
        List<RawFinding> findings = new ArrayList<>();
        result.perHostResults().forEach(host -> findings.addAll(host.evaluation().findings()));
        return new ModuleResult(
                findings, metadata(context.hostname(), result.perHostResults(), result.hostsCovered(), result.hostsAttempted()));
    }

    /**
     * {@code hostsCovered} still lists a host whose response was not gradeable: it answered, and
     * the module's other probes (CORS, TRACE, open redirect, cleartext redirect) did evaluate it.
     * Only that host's main-response rules are protected, through
     * {@link UnevaluatedRules#BY_HOST_METADATA_KEY} - per host, because the rule-wide key would
     * keep the same rules' stale findings open on every other host this run did grade.
     * {@code hostResponses} records what each host answered (graded kind, status, and
     * {@code redirectsTo} for an off-host redirect) so the UI can show why a host has no
     * document-level findings.
     */
    private static Map<String, Object> metadata(
            String rootHostname, List<HostEvaluation> evaluations, List<String> hostsCovered, int hostsAttempted) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("hostsCovered", hostsCovered);
        metadata.put("hostsAttempted", hostsAttempted);
        Map<String, List<String>> unevaluatedByHost = new TreeMap<>();
        Map<String, Object> hostResponses = new TreeMap<>();
        for (HostEvaluation host : evaluations) {
            hostResponses.put(host.hostname(), host.evaluation().response());
            if (!host.evaluation().unevaluatedRules().isEmpty()) {
                unevaluatedByHost.put(host.hostname(), List.copyOf(new TreeSet<>(host.evaluation().unevaluatedRules())));
            }
        }
        metadata.put("hostResponses", hostResponses);
        if (!unevaluatedByHost.isEmpty()) {
            log.info(
                    "HTTP headers for {}: {} host(s) gave no gradeable response this run ({}) - leaving their open "
                            + "header/cookie findings as they are",
                    rootHostname,
                    unevaluatedByHost.size(),
                    unevaluatedByHost.keySet());
            metadata.put(UnevaluatedRules.BY_HOST_METADATA_KEY, unevaluatedByHost);
        }
        return metadata;
    }
}
