package org.freedonia.bloodhound.server.subdomain;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.freedonia.bloodhound.server.findings.FindingPayload;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * The one module-type-specific branch in result ingestion: a SUBDOMAIN_ENUM
 * job's rawMetadata carries the worker's full discovered-hostname list (with
 * resolved IPs and source provenance), not findings - the module itself is
 * stateless (fetch + dedupe only) and has no idea what's "new" for this
 * target, so that comparison happens here against the subdomains table,
 * which this service also upserts. "New"/"stale" findings are synthesized as
 * ordinary FindingPayloads and merged into the module's (normally empty)
 * reported-findings list before the standard FindingReconciler
 * dedup/resolution path runs on them - so a SUBDOMAIN_NEW_UNEXPECTED finding
 * that isn't reproduced next run (because the hostname now has a
 * last_resolved_at, so is no longer newly live) resolves itself
 * automatically, matching its Info/one-time-notification intent.
 *
 * <p>Dangling-CNAME, cloud-storage-bucket public-listing, and NS-delegation
 * takeover confirmation used to be synthesized here too, from flags
 * SUBDOMAIN_ENUM's rawMetadata carried - but those three come from an
 * active HTTP GET or direct-to-nameserver DNS probe, not passive discovery,
 * so they moved to {@code SubdomainTakeoverCheckModule} (Tier 2,
 * authorization-gated), which now emits SUBDOMAIN_DANGLING_CNAME/
 * EXPOSURE_CLOUD_BUCKET_PUBLIC_LISTING/SUBDOMAIN_NS_DELEGATION_TAKEOVER as
 * plain RawFindings directly - no synthesis branch needed here for them any
 * more.
 */
@Service
public class SubdomainIngestionService {

    private static final Logger log = LoggerFactory.getLogger(SubdomainIngestionService.class);
    static final int RESOLVER_OUTAGE_MIN_HOSTS = 10;
    static final String STALE_RULE = "SUBDOMAIN_STALE_NOT_RESOLVING";

    /** Mirrors the worker's SubdomainEnumModule keys. */
    static final String FAILED_SOURCES_KEY = "failedSources";

    static final String RESOLUTION_KEY = "resolution";

    private final SubdomainRepository subdomainRepository;

    public SubdomainIngestionService(SubdomainRepository subdomainRepository) {
        this.subdomainRepository = subdomainRepository;
    }

    /**
     * What one SUBDOMAIN_ENUM result amounts to: the findings to reconcile, plus the rules whose
     * open findings this run could not speak to (rule-wide, or per host) - passed to
     * FindingReconciler alongside the module's own {@code UnevaluatedRules} metadata. STALE is
     * synthesised here rather than reported by the worker, so only this service knows when a run
     * that did not reproduce it had no basis to resolve it.
     */
    public record Ingestion(
            List<FindingPayload> findings, Set<String> unevaluatedRules, Map<String, Set<String>> unevaluatedRulesByHost) {

        /**
         * The hosts this run definitively saw not resolving: those it raised
         * SUBDOMAIN_STALE_NOT_RESOLVING for. Never includes a host whose lookup got no answer, any
         * host in a run that looked like a resolver outage, or a name that has never resolved -
         * see {@link SubdomainIngestionService#ingest}. Feeds findings.DeadHostFindingCloser.
         */
        public Set<String> nonResolvingHosts() {
            Set<String> hosts = new HashSet<>();
            for (FindingPayload finding : findings) {
                if (STALE_RULE.equals(finding.ruleId()) && finding.affectedAsset() != null) {
                    hosts.add(finding.affectedAsset());
                }
            }
            return Set.copyOf(hosts);
        }
    }

    /** The findings half of {@link #ingest}, for callers that reconcile without the unevaluated sets. */
    public List<FindingPayload> ingestAndSynthesizeFindings(
            UUID targetId, Map<String, Object> rawMetadata, List<FindingPayload> reportedFindings) {
        return ingest(targetId, rawMetadata, reportedFindings).findings();
    }

    /** How one host's resolution this run reads, from the worker's per-entry resolution field. */
    enum Resolution {
        RESOLVED,
        NOT_RESOLVING,
        /** No resolver answered (SERVFAIL/timeout): says nothing about the host. */
        UNKNOWN
    }

    public Ingestion ingest(UUID targetId, Map<String, Object> rawMetadata, List<FindingPayload> reportedFindings) {
        List<Map<String, Object>> discovered = extractSubdomainList(rawMetadata);
        Set<String> everResolved = subdomainRepository.findHostnamesEverResolved(targetId);
        boolean resolverOutage = looksLikeResolverOutage(discovered, everResolved);
        Set<String> unevaluatedRules = new HashSet<>();
        Map<String, Set<String>> unevaluatedByHost = new HashMap<>();
        if (resolverOutage) {
            log.warn(
                    "SUBDOMAIN_ENUM for target {}: none of its {} previously-resolving hostnames resolved this run - "
                            + "treating as a resolver outage, not a mass decommission; no stale findings, liveness unchanged",
                    targetId,
                    everResolved.size());
            // Not adding STALE findings is only half of "no stale findings": without this, every
            // stale finding already open would be resolved by the run that could not see anything,
            // then re-created by the next one.
            unevaluatedRules.add(STALE_RULE);
        }

        List<FindingPayload> combined = new ArrayList<>(reportedFindings);
        Set<String> seen = new HashSet<>();
        List<String> unknownHosts = new ArrayList<>();
        for (Map<String, Object> entry : discovered) {
            String hostname = String.valueOf(entry.get("hostname"));
            if (hostname == null || hostname.isBlank() || "null".equals(hostname)) {
                continue;
            }
            seen.add(hostname);
            List<String> ipAddresses = extractIpAddresses(entry.get("ipAddresses"));
            String source = entry.get("source") == null ? "UNKNOWN" : String.valueOf(entry.get("source"));
            Resolution resolution = resolutionOf(entry);

            if (resolution == Resolution.UNKNOWN) {
                // The worker asked and heard nothing back. That is not "no longer resolving":
                // leave this host's liveness (is_active, last_resolved_at, stored IPs - and with
                // them its place in the Tier 1/2 fan-out) as it was, raise neither STALE nor NEW,
                // and keep an open STALE finding open rather than resolving it.
                unknownHosts.add(hostname);
                subdomainRepository.upsert(targetId, hostname, source, ipAddresses, null, false);
                unevaluatedByHost.computeIfAbsent(hostname, h -> new HashSet<>()).add(STALE_RULE);
                continue;
            }

            // Always null now: SUBDOMAIN_ENUM's rawMetadata no longer carries dangling-CNAME
            // data (see this class's own javadoc) - SubdomainTakeoverCheckModule confirms that
            // live, Tier 2 only, straight into a finding, not back into this column.
            subdomainRepository.upsert(targetId, hostname, source, ipAddresses, null, !resolverOutage);

            if (!resolverOutage && everResolved.contains(hostname) && resolution == Resolution.NOT_RESOLVING) {
                // A hostname that HAS resolved on a past run (last_resolved_at - see V54; not
                // merely "is in the table", which every never-resolving CT artifact also is)
                // and whose resolution attempt this run definitively came back with nothing
                // (NXDOMAIN/NODATA). Reproducing every run keeps this OPEN via the normal
                // reconciler dedup; a later scan where it resolves again lets it resolve itself,
                // exactly like SUBDOMAIN_DANGLING_CNAME's "reconfirmed or it closes" behavior.
                combined.add(new FindingPayload(
                        STALE_RULE,
                        "LOW",
                        "SUBDOMAIN_HYGIENE",
                        "Subdomain no longer resolving",
                        "This subdomain was previously discovered and tracked but no longer resolves to any "
                                + "IP address, which may indicate abandoned infrastructure or a dangling DNS record.",
                        hostname,
                        Map.of("source", source)));
            }

            // "New" means newly LIVE: the first run in which this name has ever resolved (see
            // last_resolved_at / V54), not the first run it appeared in an enumeration source.
            // A name that resolves to nothing is, overwhelmingly, a certificate-transparency
            // artifact of a host that no longer exists - 78,000 of the 102,000 findings this
            // rule had produced in this deployment were exactly that (41,267 of github.com's
            // 41,698 "new subdomains" never resolved). Those still land in the subdomains
            // inventory as inactive; if one later comes to life it fires then, as new surface.
            if (!everResolved.contains(hostname) && resolution == Resolution.RESOLVED) {
                combined.add(new FindingPayload(
                        "SUBDOMAIN_NEW_UNEXPECTED",
                        "INFO",
                        "SUBDOMAIN_HYGIENE",
                        "New subdomain discovered",
                        "A subdomain not previously observed for this target was discovered via passive "
                                + "enumeration (certificate transparency and/or passive OSINT sources).",
                        hostname,
                        Map.of("ipAddresses", ipAddresses, "source", source)));
            }
        }
        if (!unknownHosts.isEmpty()) {
            // Every run, not once: a host whose lookups fail every run keeps an open STALE finding
            // open indefinitely, and this line is how that gets noticed.
            log.warn(
                    "SUBDOMAIN_ENUM for target {}: {} host(s) got no DNS answer this run - liveness and stale "
                            + "findings left as they were; e.g. {}",
                    targetId,
                    unknownHosts.size(),
                    unknownHosts.subList(0, Math.min(10, unknownHosts.size())));
        }

        protectHostsOfFailedSources(targetId, rawMetadata, everResolved, seen, unevaluatedByHost);
        return new Ingestion(combined, Set.copyOf(unevaluatedRules), freeze(unevaluatedByHost));
    }

    /**
     * A discovery source that failed this run (crt.sh down, a CLI tool timing out) did not report
     * its hostnames, so those that only it knows about are simply absent from the run - and an
     * absent host gets no STALE finding, which the reconciler reads as "resolved". Each such
     * outage resolved a batch of real stale findings and the next good run re-created them.
     * A previously-resolving host missing from this run whose stored provenance includes a source
     * that failed keeps its STALE finding as it is. A host missing while all of its sources
     * succeeded is genuinely gone from discovery and still resolves, as before.
     */
    private void protectHostsOfFailedSources(
            UUID targetId,
            Map<String, Object> rawMetadata,
            Set<String> everResolved,
            Set<String> seen,
            Map<String, Set<String>> unevaluatedByHost) {
        Set<String> failedSources = extractFailedSources(rawMetadata);
        if (failedSources.isEmpty()) {
            return;
        }
        Map<String, String> sourcesByHost = subdomainRepository.findSourcesOfEverResolved(targetId);
        int protectedHosts = 0;
        for (Map.Entry<String, String> host : sourcesByHost.entrySet()) {
            if (seen.contains(host.getKey()) || !everResolved.contains(host.getKey())) {
                continue;
            }
            boolean fromFailedSource = Arrays.stream(String.valueOf(host.getValue()).split(","))
                    .map(String::trim)
                    .anyMatch(failedSources::contains);
            if (fromFailedSource) {
                unevaluatedByHost.computeIfAbsent(host.getKey(), h -> new HashSet<>()).add(STALE_RULE);
                protectedHosts++;
            }
        }
        log.warn(
                "SUBDOMAIN_ENUM for target {}: source(s) {} failed this run - stale findings on {} previously-resolving "
                        + "host(s) only they reported are left as they are",
                targetId,
                failedSources,
                protectedHosts);
    }

    /**
     * The entry's resolution as the worker reported it. An entry without one (a worker from
     * before the tri-state) reads as before: addresses mean resolved, none means not resolving.
     */
    static Resolution resolutionOf(Map<String, Object> entry) {
        Object raw = entry.get(RESOLUTION_KEY);
        if (raw != null) {
            try {
                return Resolution.valueOf(String.valueOf(raw));
            } catch (IllegalArgumentException e) {
                return Resolution.UNKNOWN;
            }
        }
        return extractIpAddresses(entry.get("ipAddresses")).isEmpty() ? Resolution.NOT_RESOLVING : Resolution.RESOLVED;
    }

    private static Set<String> extractFailedSources(Map<String, Object> rawMetadata) {
        if (rawMetadata == null || !(rawMetadata.get(FAILED_SOURCES_KEY) instanceof Collection<?> raw)) {
            return Set.of();
        }
        Set<String> out = new HashSet<>();
        for (Object item : raw) {
            if (item != null && !String.valueOf(item).isBlank()) {
                out.add(String.valueOf(item).trim());
            }
        }
        return out;
    }

    private static Map<String, Set<String>> freeze(Map<String, Set<String>> byHost) {
        Map<String, Set<String>> out = new HashMap<>();
        byHost.forEach((host, rules) -> out.put(normaliseHost(host), Set.copyOf(rules)));
        return Map.copyOf(out);
    }

    /** The form FindingReconciler matches hosts in (lowercase, no trailing dot). */
    private static String normaliseHost(String host) {
        String h = host.trim().toLowerCase(Locale.ROOT);
        return h.endsWith(".") ? h.substring(0, h.length() - 1) : h;
    }

    /**
     * A resolver outage looks like every host that has ever resolved going dark in the same run.
     * Real estates don't do that; broken DNS on the worker does (seen live: a VPN silently eating
     * the worker's DNS produced ~112,000 false "no longer resolving" findings on one target over
     * a few days, then ~112,000 resolutions once it was fixed). Below the floor there isn't
     * enough signal to call it either way, so the run is trusted.
     *
     * <p>Kept alongside the per-host UNKNOWN state, not made redundant by it: a failed lookup is
     * now UNKNOWN and never reaches this count, but a resolver that ANSWERS wrongly - a filtering
     * or hijacked resolver returning NXDOMAIN for everything - still looks definitive per host,
     * and a worker from before the tri-state reports every failure as "no addresses".
     */
    static boolean looksLikeResolverOutage(List<Map<String, Object>> discovered, Set<String> everResolved) {
        int previouslyResolvingSeen = 0;
        int resolvedNow = 0;
        for (Map<String, Object> entry : discovered) {
            String hostname = String.valueOf(entry.get("hostname"));
            Resolution resolution = resolutionOf(entry);
            // UNKNOWN hosts are already handled per host; the guard is about hosts the resolver
            // DID answer for, all saying "gone" at once.
            if (!everResolved.contains(hostname) || resolution == Resolution.UNKNOWN) {
                continue;
            }
            previouslyResolvingSeen++;
            if (resolution == Resolution.RESOLVED) {
                resolvedNow++;
            }
        }
        return previouslyResolvingSeen >= RESOLVER_OUTAGE_MIN_HOSTS && resolvedNow == 0;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> extractSubdomainList(Map<String, Object> rawMetadata) {
        if (rawMetadata == null) {
            return List.of();
        }
        Object raw = rawMetadata.get("subdomains");
        if (!(raw instanceof List<?> list)) {
            return List.of();
        }
        List<Map<String, Object>> result = new ArrayList<>();
        for (Object item : list) {
            if (item instanceof Map<?, ?> map) {
                result.add((Map<String, Object>) map);
            }
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private static List<String> extractIpAddresses(Object raw) {
        if (!(raw instanceof List<?> list)) {
            return List.of();
        }
        List<String> ips = new ArrayList<>();
        for (Object item : list) {
            if (item != null) {
                ips.add(String.valueOf(item));
            }
        }
        return ips;
    }
}
