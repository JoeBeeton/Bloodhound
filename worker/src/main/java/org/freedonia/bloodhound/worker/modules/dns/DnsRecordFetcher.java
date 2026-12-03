package org.freedonia.bloodhound.worker.modules.dns;

import java.io.InputStream;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;
import org.freedonia.bloodhound.common.net.RegistrableDomains;
import org.freedonia.bloodhound.common.net.SafeHttpGet;
import org.freedonia.bloodhound.common.net.ScanUserAgent;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.worker.modules.common.DnsLookup;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup;
import org.xbill.DNS.MXRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.SOARecord;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

/**
 * Fetch side of the DNS posture check: raw record queries only, no
 * interpretation - see DnsPostureParser for that. Uses dnsjava rather than
 * raw JNDI DNS contexts (simpler API, no native deps).
 *
 * <p>Queries go to a public recursive resolver over TCP first, falling back to
 * the platform resolver - see {@link FallbackDnsLookup} for why both halves
 * matter. TCP because a real target's apex TXT set (github.com: SPF plus
 * many site-verification records) can exceed what a UDP answer carries.
 *
 * <p>{@link #fetch} refuses to run when DNS itself is unreachable: every
 * rule DnsPostureParser derives from this data is an absence check, so an
 * empty answer set caused by a dead resolver would - and, before this guard,
 * did - fire every one of them at once on domains that publish all of it.
 * Failing the job is honest; a sheet of false "missing" findings is not.
 *
 * <p>The canary only covers a resolver that is down for the whole job. A single query failing
 * after it - SERVFAIL from one authoritative server, a dropped UDP packet retried into a
 * timeout - used to be read as "record absent" just the same. Every lookup now keeps its
 * tri-state (present / definitively absent / unknown) in {@link DnsLookupCoverage}; see
 * DnsPostureParser for how an unknown input skips its rules instead of firing them.
 */
public class DnsRecordFetcher {

    /**
     * Common DKIM selector names, per every ASM/security-scanner's shared
     * caveat: the real selector is chosen by whoever configured the mail
     * system and isn't discoverable generically, so this is inherently a
     * best-effort probe of the handful of names actually seen in practice
     * (Google Workspace's "google", Mailchimp/generic "k1", and the plain
     * "default"/"selector1"/"selector2" convention several ESPs default to).
     */
    private static final List<String> COMMON_DKIM_SELECTORS =
            List.of("default", "google", "selector1", "selector2", "k1", "dkim");

    /** Most MX records {@link #checkMx} will resolve per target - see the comment there. */
    private static final int MAX_MX_HOSTS_EXAMINED = 20;

    /**
     * The MTA-STS policy probe end to end (connect, TLS, response headers, body prefix) - see
     * {@link #fetchPolicy}. Total, per SafeHttpGet#send; the 6-second request timeout inside it
     * only bounds the wait for headers once connected.
     */
    private static final Duration MTA_STS_TOTAL_DEADLINE = Duration.ofSeconds(10);

    private final DnsLookup dns;
    private final Function<String, MtaStsPolicyCheck.Outcome> policyFetch;

    public DnsRecordFetcher() {
        HttpClient httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        this.dns = new FallbackDnsLookup(true);
        this.policyFetch = url -> fetchPolicy(httpClient, url);
    }

    /** For tests: a fake resolver and a fake HTTPS policy fetch (URL to classified outcome). */
    DnsRecordFetcher(DnsLookup dns, Function<String, MtaStsPolicyCheck.Outcome> policyFetch) {
        this.dns = dns;
        this.policyFetch = policyFetch;
    }

    /**
     * Every lookup below keeps its answered-vs-failed outcome (see {@link DnsLookupCoverage}):
     * after the canary, one SERVFAIL or timeout on, say, {@code _dmarc.<domain>} used to come back
     * as an empty list and fire DNS_DMARC_MISSING. Now that input is marked UNKNOWN and every rule
     * that reads it is skipped for this run - DnsPostureParser decides which, and DnsPostureModule
     * tells central-server so the skipped rules' open findings are left alone.
     */
    public DnsRecords fetch(String hostname) throws ScanModuleException {
        // Canary: an NS query for the target. Any answer at all (records, NXDOMAIN, NODATA) proves
        // a resolver is reachable; only a resolver-level failure on both paths fails the job.
        if (!dns.lookup(hostname, Type.NS).answered()) {
            throw new ScanModuleException(
                    "DNS resolvers unreachable - cannot assess DNS posture for " + hostname
                            + " (refusing to report every record as missing)");
        }
        DnsLookupCoverage.Builder coverage = DnsLookupCoverage.builder();

        Txt apexTxt = queryTxt(hostname);
        coverage.record(DnsCheck.SPF, apexTxt.status());
        List<String> txt = apexTxt.values();
        // The target need not be a registrable domain (app.example.com, see RegistrableDomains):
        // policy that is inherited from, or only exists at, a parent name is looked up there.
        String host = RegistrableDomains.normalize(hostname);
        String organizational = RegistrableDomains.organizationalDomain(host).orElse(host);

        Txt dmarc = queryTxt("_dmarc." + hostname);
        coverage.record(DnsCheck.DMARC, dmarc.status());
        String dmarcOrgDomain = null;
        List<String> orgDmarc = List.of();
        if (dmarc.status().answered() && !hasDmarcRecord(dmarc.values()) && !organizational.equals(host)) {
            // RFC 7489 6.6.3: no record at the exact name -> the organizational domain's record
            // applies (its sp=, else p=). Only after a definitive "none here": a failed exact
            // lookup leaves every DMARC rule unevaluated anyway.
            dmarcOrgDomain = organizational;
            Txt orgAnswer = queryTxt("_dmarc." + organizational);
            coverage.record(DnsCheck.DMARC_ORG, orgAnswer.status());
            orgDmarc = orgAnswer.values();
        }
        CaaClimb caa = climbCaa(host, coverage);
        ZoneApexFinder.Result zone = ZoneApexFinder.find(dns, host);
        boolean dnskeyPresent = false;
        if (zone.ambiguous()) {
            zone.ambiguousLookups().forEach(lookup -> coverage.unknown(DnsCheck.ZONE_CUT, lookup));
            coverage.unknown(DnsCheck.DNSKEY, "DNSKEY of the zone containing " + host + " (zone cut unknown)");
        } else {
            dnskeyPresent = present(zone.apex(), Type.DNSKEY, DnsCheck.DNSKEY, coverage);
        }

        Txt mtaStsTxtAnswer = queryTxt("_mta-sts." + hostname);
        coverage.record(DnsCheck.MTA_STS_TXT, mtaStsTxtAnswer.status());
        boolean mtaStsTxt = mtaStsTxtAnswer.values().stream().anyMatch(t -> t.toLowerCase().startsWith("v=stsv1"));
        MtaStsPolicyCheck.Outcome mtaStsPolicy = checkMtaStsPolicy(hostname);
        if (mtaStsPolicy.status() == MtaStsPolicyCheck.Status.UNKNOWN) {
            coverage.unknown(DnsCheck.MTA_STS_POLICY, mtaStsPolicyUrl(hostname) + " (" + mtaStsPolicy.reason() + ")");
        }
        Txt tlsRptAnswer = queryTxt("_smtp._tls." + hostname);
        coverage.record(DnsCheck.TLS_RPT, tlsRptAnswer.status());
        boolean tlsRpt = tlsRptAnswer.values().stream().anyMatch(t -> t.toLowerCase().startsWith("v=tlsrptv1"));
        Txt bimiAnswer = queryTxt("default._bimi." + hostname);
        coverage.record(DnsCheck.BIMI, bimiAnswer.status());
        boolean bimi = hasBimiRecord(bimiAnswer.values());
        if (!bimi && bimiAnswer.status().answered() && !organizational.equals(host)) {
            // BIMI assertion discovery falls back to the organizational domain the same way DMARC
            // policy discovery does, so a sub-domain target is covered by its org's record.
            Txt orgBimi = queryTxt("default._bimi." + organizational);
            coverage.record(DnsCheck.BIMI, orgBimi.status());
            bimi = hasBimiRecord(orgBimi.values());
        }

        List<String> dkimSelectorsFound = new ArrayList<>();
        List<String> dkimRawTxtFound = new ArrayList<>();
        for (String selector : COMMON_DKIM_SELECTORS) {
            Txt selectorTxt = queryTxt(selector + "._domainkey." + hostname);
            if (!selectorTxt.status().answered()) {
                coverage.unknown(DnsCheck.DKIM, selectorTxt.status().describe());
            } else if (!selectorTxt.values().isEmpty()) {
                dkimSelectorsFound.add(selector);
                dkimRawTxtFound.add(selectorTxt.values().get(0));
            }
        }

        boolean wildcard = probeWildcard(hostname, coverage);
        MxCheck mx = checkMx(hostname, coverage);
        // Both SPF checks follow include:/redirect= into other domains' records and are bounded
        // by SpfWalker's budgets - see its class javadoc for what an unbounded walk allowed.
        SpfWalker.TxtLookup txtLookup = name -> queryTxt(name).asWalkerAnswer();
        SpfWalker.IncludeCheck includes = SpfWalker.checkIncludes(txt, txtLookup);
        includes.unknown().forEach(name -> coverage.unknown(DnsCheck.SPF_INCLUDES, name + " TXT"));
        SoaTiming soaTiming = soaTiming(zone, coverage);
        Long soaSerial = soaTiming == null ? null : soaTiming.serial();
        boolean hasTopLevelSpf = txt.stream().anyMatch(t -> t.toLowerCase(java.util.Locale.ROOT).startsWith("v=spf1"));
        SpfWalker.Result spfWalk =
                hasTopLevelSpf ? SpfWalker.walk(hostname, txtLookup) : new SpfWalker.Result(0, false, false);
        if (spfWalk.incomplete()) {
            coverage.unknown(DnsCheck.SPF_WALK, "SPF include tree of " + hostname + " (TXT)");
        }
        Integer spfLookupCount = hasTopLevelSpf ? spfWalk.lookupCount() : null;

        return new DnsRecords(
                txt, dmarc.values(), caa.foundAt() != null, dnskeyPresent, mtaStsTxt,
                mtaStsPolicy.status() == MtaStsPolicyCheck.Status.VALID, tlsRpt, bimi, dkimSelectorsFound,
                wildcard, mx.dangling(), includes.dangling(), soaSerial, spfLookupCount, dkimRawTxtFound,
                spfWalk.usesPtrMechanism(), soaTiming == null ? null : soaTiming.refreshSeconds(),
                soaTiming == null ? null : soaTiming.retrySeconds(), spfWalk.truncated() || spfWalk.incomplete(),
                mx.nullMx(), coverage.build(), mtaStsPolicy, dmarcOrgDomain, orgDmarc, caa.foundAt(),
                caa.namesChecked(), zone.apex());
    }

    private static boolean hasDmarcRecord(List<String> txt) {
        return txt.stream().anyMatch(t -> t.toLowerCase(java.util.Locale.ROOT).startsWith("v=dmarc1"));
    }

    private static boolean hasBimiRecord(List<String> txt) {
        return txt.stream().anyMatch(t -> t.toLowerCase(java.util.Locale.ROOT).startsWith("v=bimi1"));
    }

    /** @param foundAt the name whose CAA RRset governs the target, null if none did */
    private record CaaClimb(String foundAt, List<String> namesChecked) {}

    /**
     * RFC 8659 3: the relevant CAA RRset is the one at the nearest name, climbing from the target
     * towards the root, that has one - a CAA record at example.com restricts issuance for
     * app.example.com. Each step's lookup follows CNAMEs (dnsjava's Lookup does), which is the
     * RFC 8659 behaviour; the climb then continues from the original name's parent, not the alias
     * target's (RFC 6844's erratum-era variant that RFC 8659 dropped).
     *
     * <p>Stops at the target's ICANN registrable domain rather than just below the root: above it
     * are registry suffixes (com, co.uk) that are not the customer's to configure and in practice
     * never carry CAA, and querying them would credit the registry with a control the customer
     * lacks. On a private-suffix platform (foo.github.io) the bound is the platform's registered
     * domain (github.io), because a CA really does honour CAA there for the customer's name.
     *
     * <p>Tri-state across the climb: any record found anywhere means a CAA set governs, even if a
     * nearer lookup failed (whichever of the two governs, issuance is restricted). Nothing found
     * with every step definitive is "missing"; nothing found with any step failed is UNKNOWN.
     */
    private CaaClimb climbCaa(String host, DnsLookupCoverage.Builder coverage) {
        String bound = RegistrableDomains.registrableDomain(host).orElse(host);
        List<String> names = RegistrableDomains.selfAndAncestors(host, bound);
        List<String> asked = new ArrayList<>();
        List<String> failed = new ArrayList<>();
        DnsLookupStatus exactName = null;
        for (String name : names) {
            FallbackDnsLookup.Answer answer = dns.lookup(name, Type.CAA);
            DnsLookupStatus status = DnsLookupStatus.of(name, Type.CAA, answer);
            asked.add(name);
            if (exactName == null) {
                exactName = status;
            }
            if (!answer.isEmpty()) {
                coverage.record(DnsCheck.CAA, status);
                return new CaaClimb(name, asked);
            }
            if (!answer.answered()) {
                failed.add(status.describe());
            }
        }
        if (failed.isEmpty()) {
            coverage.record(DnsCheck.CAA, exactName);
        } else {
            failed.forEach(lookup -> coverage.unknown(DnsCheck.CAA, lookup));
        }
        return new CaaClimb(null, asked);
    }

    /** A record-type lookup reduced to "any records?" - with the lookup recorded against {@code check}. */
    private boolean present(String name, int type, DnsCheck check, DnsLookupCoverage.Builder coverage) {
        FallbackDnsLookup.Answer answer = dns.lookup(name, type);
        coverage.record(check, DnsLookupStatus.of(name, type, answer));
        return !answer.isEmpty();
    }

    /** One SOA record's serial/refresh/retry, in seconds for the latter two - null if the apex has no SOA (shouldn't normally happen for a zone that answered the earlier NS canary, but DNS is DNS). See DnsPostureParser for how each is interpreted. */
    private record SoaTiming(long serial, long refreshSeconds, long retrySeconds) {}

    /**
     * The SOA of the zone containing the target (see ZoneApexFinder) - read at the apex, since a
     * sub-domain target's own SOA query is NODATA and both SOA rules silently never ran for it.
     * Ambiguous zone cut: UNKNOWN, so neither rule resolves an open finding on a guess.
     */
    private static SoaTiming soaTiming(ZoneApexFinder.Result zone, DnsLookupCoverage.Builder coverage) {
        if (zone.ambiguous()) {
            coverage.unknown(DnsCheck.SOA, "SOA of the containing zone (zone cut unknown)");
            return null;
        }
        coverage.record(DnsCheck.SOA, DnsLookupStatus.of(zone.apex(), Type.SOA, zone.apexSoa()));
        SOARecord soa = zone.soa();
        return soa == null ? null : new SoaTiming(soa.getSerial(), soa.getRefresh(), soa.getRetry());
    }

    /**
     * @param dangling MX targets definitively without an address (NXDOMAIN or NODATA for both A
     *     and AAAA from a resolver that answered)
     * @param nullMx the domain's MX set is RFC 7505's null MX alone
     */
    private record MxCheck(List<String> dangling, boolean nullMx) {}

    /**
     * MX targets that don't resolve at all (no A, no AAAA) - the same takeover shape
     * SUBDOMAIN_DANGLING_CNAME already covers for CNAMEs, applied to mail routing instead: a
     * dangling MX still means "this domain accepts mail routed to a host nobody controls
     * anymore," which anyone able to register or re-point that dangling name can intercept.
     *
     * <p>Two false positives this used to produce, both fixed here:
     * <ul>
     *   <li>A target whose A/AAAA lookup simply failed (SERVFAIL, timeout) counted as "does not
     *       resolve" - a HIGH finding from a network blip. Now only a definitive negative answer
     *       makes a target dangling; a failed lookup marks {@link DnsCheck#MX_TARGETS} UNKNOWN.
     *   <li>RFC 7505 null MX ({@code MX 0 .}) - a domain stating it receives no mail - has the
     *       root as its target, which of course has no A record, so every deliberately mail-less
     *       domain got a HIGH dangling MX with asset ".". The root target is skipped, as
     *       SubdomainDnsResolver#mxTargets already does.
     * </ul>
     */
    private MxCheck checkMx(String hostname, DnsLookupCoverage.Builder coverage) {
        FallbackDnsLookup.Answer mxAnswer = dns.lookup(hostname, Type.MX);
        coverage.record(DnsCheck.MX, DnsLookupStatus.of(hostname, Type.MX, mxAnswer));
        List<String> dangling = new ArrayList<>();
        List<MXRecord> mxRecords = mxAnswer.records().stream()
                .filter(MXRecord.class::isInstance)
                .map(MXRecord.class::cast)
                .toList();
        boolean nullMx = !mxRecords.isEmpty() && mxRecords.stream().allMatch(mx -> mx.getTarget().equals(Name.root));
        int examined = 0;
        for (MXRecord mx : mxRecords) {
            if (mx.getTarget().equals(Name.root)) {
                continue;
            }
            // Same unbounded-fan-out shape as the SPF include walk (see SpfWalker): the scanned
            // domain chooses how many MX records it publishes, a TCP answer has room for
            // thousands, and each one costs two lookups of a name whose nameservers it also
            // controls. No real domain has anywhere near this many.
            if (++examined > MAX_MX_HOSTS_EXAMINED) {
                break;
            }
            String target = mx.getTarget().toString(true);
            FallbackDnsLookup.Answer a = dns.lookup(target, Type.A);
            if (!a.isEmpty()) {
                continue;
            }
            FallbackDnsLookup.Answer aaaa = dns.lookup(target, Type.AAAA);
            if (!aaaa.isEmpty()) {
                continue;
            }
            if (a.answered() && aaaa.answered()) {
                dangling.add(target);
            } else {
                coverage.unknown(DnsCheck.MX_TARGETS, target + (a.answered() ? " AAAA" : " A"));
            }
        }
        return new MxCheck(dangling, nullMx);
    }

    /** A definitely-nonexistent name resolving at all means the zone has wildcard DNS configured on its apex. */
    private boolean probeWildcard(String hostname, DnsLookupCoverage.Builder coverage) {
        String probe = "bh-wildcard-probe-" + UUID.randomUUID().toString().replace("-", "") + "." + hostname;
        FallbackDnsLookup.Answer answer = dns.lookup(probe, Type.A);
        if (!answer.answered()) {
            // A failed probe is not "no wildcard": an open SUBDOMAIN_WILDCARD_DNS finding would
            // otherwise resolve on the blip and reappear next run.
            coverage.unknown(DnsCheck.WILDCARD, probe + " A");
        }
        return !answer.isEmpty();
    }

    private static String mtaStsPolicyUrl(String hostname) {
        return "https://mta-sts." + hostname + "/.well-known/mta-sts.txt";
    }

    /**
     * Resolves the policy host through the same lookup path as everything else first, so "no
     * such host" (a definitive absence) is told apart from "could not resolve it" - the JDK
     * resolver inside the HTTP client reports both as UnknownHostException. Only a host that
     * resolves gets the HTTPS fetch. See MtaStsPolicyCheck for how each result is classified.
     */
    private MtaStsPolicyCheck.Outcome checkMtaStsPolicy(String hostname) {
        String policyHost = "mta-sts." + hostname;
        FallbackDnsLookup.Answer a = dns.lookup(policyHost, Type.A);
        FallbackDnsLookup.Answer aaaa = a.isEmpty() ? dns.lookup(policyHost, Type.AAAA) : null;
        MtaStsPolicyCheck.Outcome beforeFetch = MtaStsPolicyCheck.fromHostLookup(a, aaaa);
        if (beforeFetch != null) {
            return beforeFetch;
        }
        return policyFetch.apply(mtaStsPolicyUrl(hostname));
    }

    /**
     * A security review found this connected via a plain, unguarded HttpClient.send() - the
     * derived hostname ("mta-sts." + the target's apex) is not itself re-checked against
     * SafeAddressValidator the way the apex is at target-creation time, and even if it were, DNS
     * for this specific subdomain is independently attacker-controlled regardless of what the
     * apex resolves to. Without a guard, this was a 443 reachability oracle into RFC1918/
     * link-local space. SafeHttpGet.get() resolves-and-checks the host before connecting, the
     * same guard every other outbound HTTP fetch in this codebase already uses.
     *
     * <p>maxRedirects 0, not some positive bound: RFC 8461 (MTA-STS) requires the policy fetch to
     * NOT follow HTTP redirects at all - a redirected response must be treated as "no valid
     * policy". SafeHttpGet throws TooManyRedirectsException for it, which MtaStsPolicyCheck
     * classifies as ABSENT (a real finding), distinct from a timeout (UNKNOWN).
     *
     * <p>A second security review found the fetch itself could be held open forever. It asked
     * for the body with {@code BodyHandlers.discarding()}, which returns only once the whole
     * body has arrived, and the request timeout stops at response headers - so the owner of any
     * tracked domain (DNS_POSTURE runs for competitor and watchlist domains too, which nobody
     * had to authorize) could serve this one well-known URL with headers and a body that never
     * ends, and the job thread - this runs directly on it - never came back. The body is read as
     * a stream, capped at {@link MtaStsPolicyCheck#MAX_POLICY_PREFIX_BYTES}, and the stream
     * SafeHttpGet hands back is itself bounded by the same total deadline - so reading the
     * prefix (to check for {@code version: STSv1}) cannot hang the thread either.
     */
    private static MtaStsPolicyCheck.Outcome fetchPolicy(HttpClient httpClient, String url) {
        try {
            HttpResponse<InputStream> response = SafeHttpGet.get(
                    httpClient, url, Duration.ofSeconds(6), MTA_STS_TOTAL_DEADLINE, ScanUserAgent.VALUE,
                    HttpResponse.BodyHandlers.ofInputStream(), 0);
            int status = response.statusCode();
            if (status < 200 || status >= 300) {
                response.body().close();
                return MtaStsPolicyCheck.fromResponse(status, null);
            }
            String prefix = SafeHttpGet.readCappedUtf8(response.body(), MtaStsPolicyCheck.MAX_POLICY_PREFIX_BYTES);
            return MtaStsPolicyCheck.fromResponse(status, prefix);
        } catch (InterruptedException e) {
            // The worker's per-job deadline interrupts the job thread; this used to swallow that.
            Thread.currentThread().interrupt();
            return MtaStsPolicyCheck.fromException(e);
        } catch (Exception e) {
            return MtaStsPolicyCheck.fromException(e);
        }
    }

    /** TXT values joined per record, plus the lookup they came from. */
    private record Txt(List<String> values, DnsLookupStatus status) {
        SpfWalker.TxtAnswer asWalkerAnswer() {
            return new SpfWalker.TxtAnswer(values, status.answered());
        }
    }

    private Txt queryTxt(String name) {
        FallbackDnsLookup.Answer answer = dns.lookup(name, Type.TXT);
        List<String> values = new ArrayList<>();
        for (Record record : answer.records()) {
            if (record instanceof TXTRecord txt) {
                values.add(String.join("", txt.getStrings()));
            }
        }
        return new Txt(values, DnsLookupStatus.of(name, Type.TXT, answer));
    }
}
