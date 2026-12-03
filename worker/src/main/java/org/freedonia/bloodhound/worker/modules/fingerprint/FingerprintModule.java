package org.freedonia.bloodhound.worker.modules.fingerprint;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.common.scanmodule.ScanTier;
import org.freedonia.bloodhound.worker.modules.common.HostFanOut;
import org.freedonia.bloodhound.worker.modules.common.PayloadSubdomains;
import org.freedonia.bloodhound.worker.modules.subdomain.SubdomainDnsResolver;
import org.springframework.stereotype.Component;

/**
 * Passive technology-stack, hosting-provider, and third-party-origin
 * fingerprinting for the target's root hostname plus its already-discovered
 * subdomains (handed over capped in the job payload by ScanRunService, since
 * this module has no database access of its own - see
 * ScanContext.jobPayload()). Produces no findings; this is informational
 * context surfaced directly in the UI, not a severity-bearing signal - "how
 * many external origins does this page's script/iframe tags actually trust"
 * (see {@link ThirdPartyOriginDecisionLogic}) is exactly the same kind of
 * supply-chain visibility as the detected technology list, not a new class
 * of signal.
 *
 * <p>Uses {@link HostFanOut#runPerHost} for the same host-count-based failure
 * semantics as the other fanned-out Tier 1 modules: an unreachable apex is
 * expected and tolerated as long as some subdomains resolve (a target can
 * legitimately have no A/AAAA record at the root while its real presence
 * lives entirely on subdomains), and the job only fails when literally every
 * attempted host - root included - was unreachable.
 *
 * <p>Attribution: a host is credited only with what it served itself - its own responses along
 * same-host redirects (see {@link TechFetcher}). A host that only redirects to another host
 * (apex to {@code www}, a subdomain to a SaaS product) is fingerprinted from its own redirect
 * response alone and reports the destination as {@code response.redirectsTo}; the destination
 * is fingerprinted only if it is itself a scanned host. Known gap: a same-site destination that
 * is not yet a known subdomain (or is outside this run's rotating 40-host batch) is not scanned
 * by this run - it is reported in metadata, not added to the subdomain inventory.
 */
@Component
public class FingerprintModule implements ScanModule {

    private static final int SUBDOMAIN_CAP = 40;
    private static final int POOL_SIZE = 10;
    private static final long PER_HOST_TIMEOUT_SECONDS = 20;

    private final TechFetcher techFetcher = new TechFetcher();
    private final AsnFetcher asnFetcher = new AsnFetcher();

    @Override
    public String moduleType() {
        return "TECH_FINGERPRINT";
    }

    @Override
    public ScanTier tier() {
        return ScanTier.TIER_1;
    }

    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        List<String> subdomains = PayloadSubdomains.from(context).stream().limit(SUBDOMAIN_CAP).toList();

        Set<String> hostnames = new LinkedHashSet<>();
        hostnames.add(context.hostname());
        hostnames.addAll(subdomains);

        // A/AAAA resolution done as one batched, internally-concurrent call
        // (SubdomainDnsResolver already bounds and parallelizes this) rather
        // than per-hostname inside the fetch loop below.
        Map<String, SubdomainDnsResolver.HostAnswer<List<String>>> answers =
                new SubdomainDnsResolver().resolveAddresses(hostnames);
        Map<String, List<String>> ipsByHost = new LinkedHashMap<>();
        answers.forEach((host, answer) -> ipsByHost.put(host, answer.isFound() ? answer.value() : List.of()));

        HostFanOut.ValueResult<Map<String, Object>> result = HostFanOut.runPerHost(
                context.hostname(),
                subdomains,
                SUBDOMAIN_CAP,
                POOL_SIZE,
                PER_HOST_TIMEOUT_SECONDS,
                hostname -> fingerprintOne(hostname, ipsByHost.getOrDefault(hostname, List.of()), context.hostname(), subdomains));

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("fingerprints", result.perHostResults());
        metadata.put("hostsCovered", result.hostsCovered());
        metadata.put("hostsAttempted", result.hostsAttempted());
        metadata.put(HOSTS_WITHOUT_ADDRESS_KEY, hostsWithoutAddress(answers, result.hostsCovered()));
        return new ModuleResult(List.<RawFinding>of(), metadata);
    }

    /**
     * Hosts whose name definitively has no A/AAAA record (NXDOMAIN, or NODATA on both) and that did
     * not answer anyway. The central store drops their stored fingerprints: a host that no longer
     * exists runs nothing, and keeping its last fingerprint would keep its TECH_* findings open
     * forever. A host whose lookup was merely inconclusive, or that resolved but did not answer
     * HTTP, is NOT listed - that run says nothing about what it runs, so its row is kept.
     */
    static List<String> hostsWithoutAddress(
            Map<String, SubdomainDnsResolver.HostAnswer<List<String>>> answers, List<String> hostsCovered) {
        Set<String> covered = new java.util.HashSet<>(hostsCovered);
        return answers.entrySet().stream()
                .filter(e -> e.getValue().status() == SubdomainDnsResolver.Status.ABSENT)
                .map(Map.Entry::getKey)
                .filter(host -> !covered.contains(host))
                .sorted()
                .toList();
    }

    /** Metadata key for {@link #hostsWithoutAddress} - read by central-server's FingerprintIngestionService. */
    static final String HOSTS_WITHOUT_ADDRESS_KEY = "hostsWithoutAddress";

    private Map<String, Object> fingerprintOne(
            String hostname, List<String> ips, String targetRootHostname, List<String> knownSubdomains) throws Exception {
        TechFetchResult fetched = techFetcher.fetch(hostname);
        List<Technology> technologies = new java.util.ArrayList<>(TechDecisionLogic.decide(fetched));

        // A second, targeted request - only made once WordPress is already confirmed from the
        // homepage fetch above, so this doesn't cost every non-WordPress host an extra request -
        // see TechFetcher#fetchWpJson for why this reliably finds installed plugins even on sites
        // that strip every other WordPress signal.
        if (technologies.stream().anyMatch(t -> t.name().equals("WordPress"))) {
            technologies.addAll(WordPressRestApiDecisionLogic.decide(techFetcher.fetchWpJson(hostname)));
        }

        String hostingProvider = null;
        String hostingAsn = null;
        String hostingAsnOrg = null;
        // Tries every resolved IP (both A and AAAA - see SubdomainDnsResolver)
        // in order, not just the first, and stops at the first one that
        // actually yields ASN data. Previously this only ever tried ips.get(0),
        // which - since A records are queried before AAAA - meant an
        // IPv6-only host got no hosting-provider data at all, and a
        // dual-stack host's data always reflected its IPv4 hosting even if
        // that particular address's ASN lookup happened to come back empty.
        for (String ip : ips) {
            AsnLookupResult asn = asnFetcher.lookup(ip);
            if (asn.asn() != null) {
                hostingAsn = asn.asn();
                hostingAsnOrg = asn.asnOrg();
                hostingProvider = HostingProviderMapper.toFriendlyName(asn.asnOrg());
                break;
            }
        }

        List<String> thirdPartyOrigins = ThirdPartyOriginDecisionLogic.extractThirdPartyOrigins(
                fetched.finalUrl() != null ? fetched.finalUrl() : "https://" + hostname + "/",
                fetched.body(),
                targetRootHostname,
                knownSubdomains);

        Map<String, Object> entry = new java.util.LinkedHashMap<>();
        entry.put("hostname", hostname);
        entry.put(
                "technologies",
                technologies.stream()
                        .map(t -> {
                            Map<String, Object> tech = new java.util.LinkedHashMap<>();
                            tech.put("name", t.name());
                            tech.put("category", t.category());
                            if (t.version() != null) {
                                tech.put("version", t.version());
                            }
                            return tech;
                        })
                        .toList());
        if (hostingProvider != null) entry.put("hostingProvider", hostingProvider);
        if (hostingAsn != null) entry.put("hostingAsn", hostingAsn);
        if (hostingAsnOrg != null) entry.put("hostingAsnOrg", hostingAsnOrg);
        entry.put("thirdPartyOrigins", thirdPartyOrigins);
        // What the host answered, so the UI (and the central store) can tell "runs nothing we
        // recognise" from "only redirects elsewhere" from "was not gradeable this run".
        // evaluated=false (a 5xx, 429 or WAF challenge) tells FingerprintIngestionService to keep
        // the host's previously stored fingerprint rather than replace it with this thin one.
        Map<String, Object> response = new java.util.LinkedHashMap<>();
        response.put("kind", fetched.grade().kind().name());
        response.put("reason", fetched.grade().reason());
        if (fetched.redirectsTo() != null) {
            response.put("redirectsTo", fetched.redirectsTo());
        }
        entry.put("response", response);
        entry.put("evaluated", fetched.evaluated());
        return entry;
    }
}
