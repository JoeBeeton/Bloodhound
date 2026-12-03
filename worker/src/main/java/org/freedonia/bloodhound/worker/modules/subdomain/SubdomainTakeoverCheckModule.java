package org.freedonia.bloodhound.worker.modules.subdomain;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.freedonia.bloodhound.common.findings.Category;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.findings.Severity;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.common.scanmodule.ScanTier;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.freedonia.bloodhound.worker.modules.common.PayloadSubdomains;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Tier 2: live takeover-confirmation checks for a single subdomain - dangling-CNAME
 * ({@link DanglingCnameChecker}), publicly-listable cloud-storage-bucket
 * ({@link CloudBucketChecker}), and dangling NS-delegation ({@link NsTakeoverChecker})
 * confirmation. Split out of SUBDOMAIN_ENUM (which stays Tier 1 and keeps doing passive discovery
 * only - crt.sh/subfinder/Katana crawl plus IP resolution) because, unlike discovery, all three
 * of these make an active HTTP GET or direct-to-nameserver DNS query against infrastructure a
 * COMPETITOR/UNAUTHORIZED target's own subdomain or cloud resources point at - the same
 * "not genuinely passive" reasoning that moved EXPOSURE_CHECKS to Tier 2 (see
 * {@code ScanRunService#TIER1_MODULE_TYPES}'s own comment). Only ever dispatched via
 * TargetController's authorization-gated deep-scan endpoint, one job per selected host (see
 * {@code ScanRunService#createDeepScan}), exactly like PORT_SCAN_DEEP/ZAP_ACTIVE_SCAN/
 * NUCLEI_SCAN/EXPOSURE_CHECKS.
 *
 * <p>Resolves this one host's own CNAME/NS records itself rather than reusing SUBDOMAIN_ENUM's
 * already-resolved data - the worker has no database access of its own to look that back up (see
 * {@link PayloadSubdomains}'s own javadoc), and a direct re-resolution is cheap for a single host
 * run as its own separate job. Emits the exact same three rule_ids/severities/descriptions
 * {@code SubdomainIngestionService} used to synthesize from SUBDOMAIN_ENUM's rawMetadata, as
 * plain {@link RawFinding}s now - these three are a pure, live-reconfirmed-every-run function of
 * this run's own checks (unlike SUBDOMAIN_NEW_UNEXPECTED/SUBDOMAIN_STALE_NOT_RESOLVING, which
 * stay there since they genuinely depend on database history), so they need no central-server
 * synthesis step and go through the ordinary finding-reconciliation path like any other module's
 * findings.
 *
 * <p>"Reconfirmed every run or it resolves" only works if every run that reports nothing actually
 * looked. A CNAME/NS lookup that got no answer, or a confirmation fetch/probe that got no
 * response, is not "no takeover here": the rule(s) it fed are listed under
 * {@link UnevaluatedRules#METADATA_KEY} so central-server leaves an open CRITICAL finding on this
 * host as it is (the job is host-scoped, so the rule-wide list only covers this host). Before,
 * one SERVFAIL resolved the finding and the next healthy run re-created it as new.
 */
@Component
public class SubdomainTakeoverCheckModule implements ScanModule {

    private static final Logger log = LoggerFactory.getLogger(SubdomainTakeoverCheckModule.class);

    static final String DANGLING_CNAME = "SUBDOMAIN_DANGLING_CNAME";
    static final String BUCKET_LISTING = "EXPOSURE_CLOUD_BUCKET_PUBLIC_LISTING";
    static final String NS_TAKEOVER = "SUBDOMAIN_NS_DELEGATION_TAKEOVER";

    private final SubdomainDnsResolver dnsResolver;
    private final DanglingCnameChecker cnameChecker;
    private final CloudBucketChecker bucketChecker;
    private final NsTakeoverChecker nsTakeoverChecker;

    @Autowired
    public SubdomainTakeoverCheckModule() {
        this(new SubdomainDnsResolver(), new DanglingCnameChecker(), new CloudBucketChecker(), new NsTakeoverChecker());
    }

    /** For tests: a fake resolver and checkers built on fake fetches. */
    SubdomainTakeoverCheckModule(
            SubdomainDnsResolver dnsResolver,
            DanglingCnameChecker cnameChecker,
            CloudBucketChecker bucketChecker,
            NsTakeoverChecker nsTakeoverChecker) {
        this.dnsResolver = dnsResolver;
        this.cnameChecker = cnameChecker;
        this.bucketChecker = bucketChecker;
        this.nsTakeoverChecker = nsTakeoverChecker;
    }

    @Override
    public String moduleType() {
        return "SUBDOMAIN_TAKEOVER_CHECK";
    }

    @Override
    public ScanTier tier() {
        return ScanTier.TIER_2;
    }

    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        String host = PayloadSubdomains.singleHost(context);
        List<RawFinding> findings = new ArrayList<>();
        Set<String> unevaluated = new TreeSet<>();

        SubdomainDnsResolver.HostAnswer<String> cname =
                dnsResolver.lookupCnames(List.of(host)).getOrDefault(host, SubdomainDnsResolver.HostAnswer.unknown());
        if (cname.isUnknown()) {
            // Without the CNAME answer none of the three checks can run: the CNAME ones have no
            // target, and NS eligibility depends on there being no CNAME.
            unevaluated.addAll(List.of(DANGLING_CNAME, BUCKET_LISTING, NS_TAKEOVER));
            return result(host, findings, unevaluated, "CNAME lookup got no answer");
        }
        Map<String, String> cnames = cname.isFound() ? Map.of(host, cname.value()) : Map.of();

        DanglingCnameChecker.Result cnameCheck = cnameChecker.checkAll(cnames).get(host);
        if (cnameCheck != null && cnameCheck.inconclusive()) {
            unevaluated.add(DANGLING_CNAME);
        }
        if (cnameCheck != null && cnameCheck.confirmedDangling()) {
            findings.add(new RawFinding(
                    "SUBDOMAIN_DANGLING_CNAME",
                    Severity.CRITICAL,
                    Category.SUBDOMAIN_HYGIENE,
                    "Dangling CNAME - possible subdomain takeover",
                    "This subdomain's CNAME points to a " + cnameCheck.matchedService() + " resource that "
                            + "responded as unclaimed, allowing an attacker to claim it and serve content from "
                            + "this subdomain.",
                    host,
                    Map.of("cnameTarget", cnameCheck.cnameTarget(), "service", cnameCheck.matchedService())));
        }

        CloudBucketChecker.Result bucketCheck = bucketChecker.checkAll(cnames).get(host);
        if (bucketCheck != null && bucketCheck.inconclusive()) {
            unevaluated.add(BUCKET_LISTING);
        }
        if (bucketCheck != null && bucketCheck.publiclyListable()) {
            String provider = bucketCheck.provider().name();
            findings.add(new RawFinding(
                    "EXPOSURE_CLOUD_BUCKET_PUBLIC_LISTING",
                    Severity.CRITICAL,
                    Category.EXPOSURE,
                    "Publicly listable cloud storage bucket",
                    "This subdomain's CNAME points directly at a " + provider + " storage bucket that allows "
                            + "anyone to list its full contents without authentication.",
                    host,
                    Map.of("provider", provider, "checkUrl", bucketCheck.checkUrl())));
        }

        // See SubdomainEnumModule#excludeCnamedHosts' own javadoc for why a CNAME'd hostname is
        // never NS-eligible at all.
        List<String> nsEligibleHosts = SubdomainEnumModule.excludeCnamedHosts(List.of(host), cnames);
        if (!nsEligibleHosts.isEmpty()) {
            SubdomainDnsResolver.HostAnswer<List<String>> ns = dnsResolver
                    .lookupNameServers(nsEligibleHosts)
                    .getOrDefault(host, SubdomainDnsResolver.HostAnswer.unknown());
            if (ns.isUnknown()) {
                unevaluated.add(NS_TAKEOVER);
            }
            Map<String, List<String>> nameservers =
                    ns.isFound() && !ns.value().isEmpty() ? Map.of(host, ns.value()) : Map.of();
            NsTakeoverChecker.Result nsTakeoverCheck = nsTakeoverChecker.checkAll(nameservers).get(host);
            if (nsTakeoverCheck != null && nsTakeoverCheck.inconclusive()) {
                unevaluated.add(NS_TAKEOVER);
            }
            if (nsTakeoverCheck != null && nsTakeoverCheck.confirmedTakeover()) {
                findings.add(new RawFinding(
                        "SUBDOMAIN_NS_DELEGATION_TAKEOVER",
                        Severity.CRITICAL,
                        Category.SUBDOMAIN_HYGIENE,
                        "Dangling NS delegation - possible subdomain takeover",
                        "This subdomain is delegated to " + nsTakeoverCheck.provider() + " nameserver "
                                + nsTakeoverCheck.nameserver() + ", which does not answer authoritatively for it - "
                                + "the corresponding hosted zone appears to be deprovisioned or never created, and "
                                + "anyone who notices can claim it.",
                        host,
                        Map.of("provider", nsTakeoverCheck.provider(), "nameserver", nsTakeoverCheck.nameserver())));
            }
        }

        return result(host, findings, unevaluated, "a lookup or confirmation probe got no response");
    }

    private static ModuleResult result(String host, List<RawFinding> findings, Set<String> unevaluated, String why) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("host", host);
        if (!unevaluated.isEmpty()) {
            // Logged every run: a host that never answers keeps its open finding open
            // indefinitely, and this is how that gets noticed.
            log.warn("takeover checks for {} inconclusive ({}) - leaving open {} findings as they are", host, why, unevaluated);
            metadata.put(UnevaluatedRules.METADATA_KEY, List.copyOf(unevaluated));
        }
        return new ModuleResult(findings, metadata);
    }
}
