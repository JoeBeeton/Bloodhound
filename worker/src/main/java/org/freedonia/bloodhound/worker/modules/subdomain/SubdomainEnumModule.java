package org.freedonia.bloodhound.worker.modules.subdomain;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.common.scanmodule.ScanTier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Aggregates every configured SubdomainSource (crt.sh + subfinder as of
 * Milestone 6b, katana's js-crawl mode added afterward - see KatanaCliSource)
 * and resolves current IPs for what it finds, handing the full raw list to
 * central-server via ModuleResult.rawMetadata() rather than emitting
 * "new subdomain" findings itself - "is this hostname new" is a
 * database-backed question only central-server can answer (see
 * SubdomainIngestionService), so this module stays a stateless
 * fetch-and-aggregate step, matching the fetch/parse testability split used
 * by the other Tier 1 modules.
 *
 * <p>Deliberately does NOT run dangling-CNAME, cloud-storage-bucket
 * public-listing, or NS-delegation takeover confirmation (DanglingCnameChecker/
 * CloudBucketChecker/NsTakeoverChecker) any more - a security/legal review
 * found all three make an active HTTP GET or direct-to-nameserver DNS query
 * against infrastructure a COMPETITOR/UNAUTHORIZED target's own subdomain or
 * cloud resources point at, a materially different risk to run
 * unconditionally than this module's own passive discovery + IP resolution.
 * See {@code SubdomainTakeoverCheckModule} (Tier 2, authorization-gated, one
 * job per already-discovered host) for where those three checkers moved -
 * {@link #excludeCnamedHosts} stays here as a small, well-tested pure
 * utility that module now calls into.
 *
 * <p>A source failing entirely (e.g. crt.sh's documented flakiness, or
 * subfinder's binary being unavailable) does not fail the module as long as
 * at least one other source produced results; the module only fails if
 * every configured source failed. The failed sources are named in
 * {@link #FAILED_SOURCES_KEY} so central-server does not read "this source's
 * hostnames are missing from the run" as "those hostnames are gone".
 *
 * <p>Each subdomain entry carries {@link #RESOLUTION_KEY}: RESOLVED,
 * NOT_RESOLVING (NXDOMAIN/NODATA) or UNKNOWN (no resolver answered). Only the
 * first two are facts about the host; central-server leaves an UNKNOWN host's
 * liveness and its stale/new findings exactly as they were.
 */
@Component
public class SubdomainEnumModule implements ScanModule {

    private static final Logger log = LoggerFactory.getLogger(SubdomainEnumModule.class);

    /** rawMetadata key: names of the sources that failed this run (absent when none did). */
    public static final String FAILED_SOURCES_KEY = "failedSources";

    /** Per-subdomain-entry key: RESOLVED / NOT_RESOLVING / UNKNOWN. */
    public static final String RESOLUTION_KEY = "resolution";

    /** rawMetadata key: how many discovered hosts' A/AAAA lookups got no answer this run. */
    static final String UNKNOWN_COUNT_KEY = "dnsUnknownHosts";

    /** How many of those hosts to name in the WARN line - the entries themselves carry the full list. */
    private static final int UNKNOWN_EXAMPLES = 10;

    private final List<SubdomainSource> sources;
    private final SubdomainDnsResolver dnsResolver;

    @org.springframework.beans.factory.annotation.Autowired
    public SubdomainEnumModule(List<SubdomainSource> sources) {
        this(sources, new SubdomainDnsResolver());
    }

    /** For tests: fake sources and a resolver backed by a fake DnsLookup. */
    SubdomainEnumModule(List<SubdomainSource> sources, SubdomainDnsResolver dnsResolver) {
        this.sources = sources;
        this.dnsResolver = dnsResolver;
    }

    @Override
    public String moduleType() {
        return "SUBDOMAIN_ENUM";
    }

    @Override
    public ScanTier tier() {
        return ScanTier.TIER_1;
    }

    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        Map<String, List<String>> perSourceResults = new LinkedHashMap<>();
        List<String> failures = new ArrayList<>();
        List<String> failedSources = new ArrayList<>();
        for (SubdomainSource source : sources) {
            try {
                perSourceResults.put(source.sourceName(), source.discover(context.hostname()));
            } catch (Exception e) {
                failures.add(source.sourceName() + ": " + e.getMessage());
                failedSources.add(source.sourceName());
                log.warn("subdomain source {} failed for {}: {}", source.sourceName(), context.hostname(), e.getMessage());
            }
        }
        // Every source throws when it could not run (crt.sh fetch error, a CLI tool that is
        // missing, timed out or exited non-zero with no output) rather than returning an empty
        // list - "found nothing" and "could not look" must stay apart, or a failed source's
        // hostnames silently drop out of the run. One failed source still leaves the module
        // useful; every source failing means there is no discovery result at all to report, so
        // the job fails and nothing is reconciled.
        if (perSourceResults.isEmpty()) {
            throw new ScanModuleException(
                    "subdomain discovery failed for " + context.hostname() + " - every source failed: " + failures);
        }

        Map<String, TreeSet<String>> merged = SubdomainMerge.merge(perSourceResults);
        List<String> discovered = merged.keySet().stream().sorted().toList();

        Map<String, SubdomainDnsResolver.HostAnswer<List<String>>> resolved = dnsResolver.resolveAddresses(discovered);

        List<Map<String, Object>> subdomainEntries = new ArrayList<>();
        List<String> unknownHosts = new ArrayList<>();
        for (String hostname : discovered) {
            SubdomainDnsResolver.HostAnswer<List<String>> answer =
                    resolved.getOrDefault(hostname, SubdomainDnsResolver.HostAnswer.unknown());
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("hostname", hostname);
            entry.put("ipAddresses", answer.isFound() ? answer.value() : List.of());
            entry.put(RESOLUTION_KEY, resolutionOf(answer));
            entry.put("source", String.join(",", merged.get(hostname)));
            subdomainEntries.add(entry);
            if (answer.isUnknown()) {
                unknownHosts.add(hostname);
            }
        }

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("subdomains", subdomainEntries);
        metadata.put("totalDiscovered", merged.size());
        if (!failedSources.isEmpty()) {
            metadata.put(FAILED_SOURCES_KEY, List.copyOf(failedSources));
        }
        if (!unknownHosts.isEmpty()) {
            // Every run, not once: a host whose lookups fail on every run keeps any open
            // "no longer resolving" finding open indefinitely, and this line plus the count in the
            // job metadata is how that gets noticed.
            log.warn(
                    "SUBDOMAIN_ENUM for {}: {} of {} hosts got no DNS answer (SERVFAIL/timeout) - reported as "
                            + "UNKNOWN, their liveness and stale findings stay as they were; e.g. {}",
                    context.hostname(),
                    unknownHosts.size(),
                    discovered.size(),
                    unknownHosts.subList(0, Math.min(UNKNOWN_EXAMPLES, unknownHosts.size())));
            metadata.put(UNKNOWN_COUNT_KEY, unknownHosts.size());
        }
        return new ModuleResult(List.of(), metadata);
    }

    static String resolutionOf(SubdomainDnsResolver.HostAnswer<?> answer) {
        return switch (answer.status()) {
            case FOUND -> "RESOLVED";
            case ABSENT -> "NOT_RESOLVING";
            case UNKNOWN -> "UNKNOWN";
        };
    }

    /**
     * Pure filter, split out purely so it's unit-testable without a real DNS resolver: a
     * hostname with a resolved CNAME is excluded from NS-delegation takeover checking, since a
     * name with a CNAME record cannot also carry an NS RRset at that same owner name (RFC 1035
     * S3.6.2) - any such hostname is therefore not a candidate for real NS delegation at all.
     */
    static List<String> excludeCnamedHosts(List<String> discovered, Map<String, String> cnames) {
        return discovered.stream().filter(hostname -> !cnames.containsKey(hostname)).toList();
    }
}
