package org.freedonia.bloodhound.worker.modules.dns;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.common.scanmodule.ScanTier;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * SPF/DMARC/CAA/DNSSEC/MTA-STS/TLS-RPT/BIMI/DKIM presence checks plus the
 * zone-level lame-delegation check - all plain DNS (and, for MTA-STS's
 * policy file, a plain HTTPS GET) queries, no different in kind from what any
 * resolver or browser does. Apex-only by design (unlike HTTP_HEADERS/
 * TLS_ANALYSIS/etc., which fan out across subdomains) since every one of
 * these is a domain-wide concern, not a per-host one.
 *
 * <p>Deliberately does NOT attempt a zone transfer (AXFR) or probe for open
 * recursion - a security/legal review found those two actually attack the
 * nameserver (requesting its full zone data / using it to recursively
 * resolve an unrelated domain), a materially different risk to run
 * unconditionally against a COMPETITOR/UNAUTHORIZED target than this
 * module's otherwise-passive lookups. {@link DnsZoneFetcher#fetch} is called
 * with {@code includeActiveExploitProbes=false} here for exactly that reason
 * - see {@code DnsZoneExploitModule} (Tier 2, authorization-gated) for where
 * those two checks moved.
 */
@Component
public class DnsPostureModule implements ScanModule {

    private static final Logger log = LoggerFactory.getLogger(DnsPostureModule.class);

    private final DnsRecordFetcher fetcher = new DnsRecordFetcher();
    private final DnsZoneFetcher zoneFetcher = new DnsZoneFetcher();

    @Override
    public String moduleType() {
        return "DNS_POSTURE";
    }

    @Override
    public ScanTier tier() {
        return ScanTier.TIER_1;
    }

    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        try {
            DnsRecords records = fetcher.fetch(context.hostname());
            DnsPostureParser.Evaluation evaluation = DnsPostureParser.evaluate(context.hostname(), records);
            List<RawFinding> findings = new ArrayList<>(evaluation.findings());
            // NS lives at the zone apex: for a sub-domain target the lame-delegation check used to
            // ask NS of a name that has none, find no nameservers and report "checked, fine".
            String zoneApex = records.zoneApex() != null ? records.zoneApex() : context.hostname();
            DnsZoneFetcher.ZoneCheck zone = zoneFetcher.fetchWithCoverage(zoneApex, false);
            List<DnsZoneFetcher.NsCheckResult> zoneChecks = zone.results();
            findings.addAll(DnsZoneDecisionLogic.decide(zoneChecks));
            // Coverage, not findings: the lame-delegation check needs direct TCP/53 to each
            // nameserver, which some deployment networks block outright. Recorded so an operator
            // can tell "no zone findings" apart from "zone checks couldn't run" - see NsCheckResult.
            long unreachable = zoneChecks.stream().filter(r -> !r.reachable()).count();
            if (unreachable > 0 && unreachable == zoneChecks.size()) {
                log.warn(
                        "none of {}'s {} nameservers accept TCP/53 from this worker - the lame delegation check "
                                + "could not run (outbound port 53 blocked?)",
                        context.hostname(),
                        zoneChecks.size());
            }
            Set<String> unevaluated = new TreeSet<>(evaluation.unevaluatedRules());
            if (!zone.complete() || records.coverage().isUnknown(DnsCheck.ZONE_CUT)) {
                // Ambiguous zone cut (see ZoneApexFinder): the NS set probed may belong to the
                // wrong zone, so "no lame nameserver" would be a guess.
                unevaluated.add("DNS_NS_LAME_DELEGATION");
            }
            List<String> unknownLookups = new ArrayList<>(records.coverage().unknownLookups());
            unknownLookups.addAll(zone.unknownLookups());
            return new ModuleResult(findings, metadata(context.hostname(), zoneChecks.size(), unreachable, unevaluated, unknownLookups));
        } catch (Exception e) {
            throw new ScanModuleException("DNS posture check failed for " + context.hostname(), e);
        }
    }

    /**
     * {@link UnevaluatedRules#METADATA_KEY} tells central-server which rules this run could not
     * evaluate, so their open findings are kept rather than resolved (see DnsPostureParser's class
     * javadoc for why not firing alone is not enough). The unknown lookups behind them go into the
     * job's stored metadata and log so an operator can see why a rule was skipped.
     *
     * <p>Why skip-and-protect rather than failing the job when lookups go UNKNOWN: the NS canary
     * already fails the job when DNS is down outright. Past it, failing would throw away every
     * definitive result of the run for one bad name, and a name that SERVFAILs persistently (a
     * broken delegation for {@code _dmarc} or one MX host - it happens) would fail the job on
     * every retry, forever, leaving the target with no DNS posture at all.
     */
    static Map<String, Object> metadata(
            String hostname, int nameserversChecked, long unreachable, Set<String> unevaluated, List<String> unknownLookups) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("nameserversChecked", nameserversChecked);
        metadata.put("nameserversUnreachable", unreachable);
        if (!unevaluated.isEmpty()) {
            log.warn(
                    "DNS posture for {}: {} lookup(s) got no answer from any resolver ({}) - skipping rules {} this run "
                            + "and leaving their open findings as they are",
                    hostname,
                    unknownLookups.size(),
                    unknownLookups,
                    unevaluated);
            metadata.put(UnevaluatedRules.METADATA_KEY, List.copyOf(unevaluated));
            metadata.put("dnsLookupsUnknown", List.copyOf(unknownLookups));
        }
        return metadata;
    }
}
