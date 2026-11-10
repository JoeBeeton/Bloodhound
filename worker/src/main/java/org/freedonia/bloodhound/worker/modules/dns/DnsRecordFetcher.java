package org.freedonia.bloodhound.worker.modules.dns;

import java.io.InputStream;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.freedonia.bloodhound.common.net.SafeHttpGet;
import org.freedonia.bloodhound.common.net.ScanUserAgent;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup;
import org.xbill.DNS.MXRecord;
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

    /** Most MX records {@link #findDanglingMxHosts} will resolve per target - see the comment there. */
    private static final int MAX_MX_HOSTS_EXAMINED = 20;

    /**
     * The MTA-STS policy probe end to end (connect, TLS, response headers) - see
     * {@link #fetchesOk}. Total, per SafeHttpGet#send; the 6-second request timeout inside it
     * only bounds the wait for headers once connected.
     */
    private static final Duration MTA_STS_TOTAL_DEADLINE = Duration.ofSeconds(10);

    private final FallbackDnsLookup dns = new FallbackDnsLookup(true);
    private final HttpClient httpClient;

    public DnsRecordFetcher() {
        this.httpClient =
                HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    public DnsRecords fetch(String hostname) throws ScanModuleException {
        // Canary: an NS query for the target. Any answer at all (records, NXDOMAIN, NODATA) proves
        // a resolver is reachable; only a resolver-level failure on both paths fails the job.
        if (!dns.lookup(hostname, Type.NS).answered()) {
            throw new ScanModuleException(
                    "DNS resolvers unreachable - cannot assess DNS posture for " + hostname
                            + " (refusing to report every record as missing)");
        }
        List<String> txt = queryTxt(hostname);
        List<String> dmarcTxt = queryTxt("_dmarc." + hostname);
        boolean caaPresent = !queryRecords(hostname, Type.CAA).isEmpty();
        boolean dnskeyPresent = !queryRecords(hostname, Type.DNSKEY).isEmpty();

        boolean mtaStsTxt = queryTxt("_mta-sts." + hostname).stream()
                .anyMatch(t -> t.toLowerCase().startsWith("v=stsv1"));
        boolean mtaStsPolicy = fetchesOk("https://mta-sts." + hostname + "/.well-known/mta-sts.txt");
        boolean tlsRpt = queryTxt("_smtp._tls." + hostname).stream()
                .anyMatch(t -> t.toLowerCase().startsWith("v=tlsrptv1"));
        boolean bimi = queryTxt("default._bimi." + hostname).stream()
                .anyMatch(t -> t.toLowerCase().startsWith("v=bimi1"));

        List<String> dkimSelectorsFound = new ArrayList<>();
        List<String> dkimRawTxtFound = new ArrayList<>();
        for (String selector : COMMON_DKIM_SELECTORS) {
            List<String> selectorTxt = queryTxt(selector + "._domainkey." + hostname);
            if (!selectorTxt.isEmpty()) {
                dkimSelectorsFound.add(selector);
                dkimRawTxtFound.add(selectorTxt.get(0));
            }
        }

        boolean wildcard = probeWildcard(hostname);
        List<String> danglingMx = findDanglingMxHosts(hostname);
        // Both SPF checks follow include:/redirect= into other domains' records and are bounded
        // by SpfWalker's budgets - see its class javadoc for what an unbounded walk allowed.
        List<String> danglingSpfIncludes = SpfWalker.findDanglingIncludes(txt, this::queryTxt);
        SoaTiming soaTiming = querySoaRecord(hostname);
        Long soaSerial = soaTiming == null ? null : soaTiming.serial();
        boolean hasTopLevelSpf = txt.stream().anyMatch(t -> t.toLowerCase(java.util.Locale.ROOT).startsWith("v=spf1"));
        SpfWalker.Result spfWalk =
                hasTopLevelSpf ? SpfWalker.walk(hostname, this::queryTxt) : new SpfWalker.Result(0, false, false);
        Integer spfLookupCount = hasTopLevelSpf ? spfWalk.lookupCount() : null;

        return new DnsRecords(
                txt, dmarcTxt, caaPresent, dnskeyPresent, mtaStsTxt, mtaStsPolicy, tlsRpt, bimi, dkimSelectorsFound,
                wildcard, danglingMx, danglingSpfIncludes, soaSerial, spfLookupCount, dkimRawTxtFound,
                spfWalk.usesPtrMechanism(), soaTiming == null ? null : soaTiming.refreshSeconds(),
                soaTiming == null ? null : soaTiming.retrySeconds(), spfWalk.truncated());
    }


    /** One SOA record's serial/refresh/retry, in seconds for the latter two - null if the apex has no SOA (shouldn't normally happen for a zone that answered the earlier NS canary, but DNS is DNS). See DnsPostureParser for how each is interpreted. */
    private record SoaTiming(long serial, long refreshSeconds, long retrySeconds) {}

    private SoaTiming querySoaRecord(String hostname) {
        for (Record record : queryRecords(hostname, Type.SOA)) {
            if (record instanceof SOARecord soa) {
                return new SoaTiming(soa.getSerial(), soa.getRefresh(), soa.getRetry());
            }
        }
        return null;
    }

    /**
     * MX targets that don't resolve at all (no A, no AAAA) - the same takeover shape
     * SUBDOMAIN_DANGLING_CNAME already covers for CNAMEs, applied to mail routing instead: a
     * dangling MX still means "this domain accepts mail routed to a host nobody controls
     * anymore," which anyone able to register or re-point that dangling name can intercept.
     */
    private List<String> findDanglingMxHosts(String hostname) {
        List<String> dangling = new ArrayList<>();
        int examined = 0;
        for (Record record : queryRecords(hostname, Type.MX)) {
            if (!(record instanceof MXRecord mx)) {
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
            boolean resolves = !queryRecords(target, Type.A).isEmpty() || !queryRecords(target, Type.AAAA).isEmpty();
            if (!resolves) {
                dangling.add(target);
            }
        }
        return dangling;
    }

    /** A definitely-nonexistent name resolving at all means the zone has wildcard DNS configured on its apex. */
    private boolean probeWildcard(String hostname) {
        String probe = "bh-wildcard-probe-" + UUID.randomUUID().toString().replace("-", "") + "." + hostname;
        return !queryRecords(probe, Type.A).isEmpty();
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
     * policy," which SafeHttpGet.get() already does for free here (a 3xx with nowhere left to go
     * throws, caught below and treated the same as any other failed fetch), so this is both the
     * security fix and the spec-correct behavior in one change.
     *
     * <p>A second security review found the fetch itself could be held open forever. It asked
     * for the body with {@code BodyHandlers.discarding()}, which returns only once the whole
     * body has arrived, and the request timeout stops at response headers - so the owner of any
     * tracked domain (DNS_POSTURE runs for competitor and watchlist domains too, which nobody
     * had to authorize) could serve this one well-known URL with headers and a body that never
     * ends, and the job thread - this runs directly on it - never came back. That was the
     * cheapest way found to hang a worker. Presence of the policy is answered by the status
     * line, so the body is now requested as a stream and closed unread, under a total deadline.
     */
    private boolean fetchesOk(String url) {
        try {
            HttpResponse<InputStream> response = SafeHttpGet.get(
                    httpClient, url, Duration.ofSeconds(6), MTA_STS_TOTAL_DEADLINE, ScanUserAgent.VALUE,
                    HttpResponse.BodyHandlers.ofInputStream(), 0);
            response.body().close();
            return response.statusCode() >= 200 && response.statusCode() < 300;
        } catch (Exception e) {
            return false;
        }
    }

    private List<String> queryTxt(String name) {
        List<String> values = new ArrayList<>();
        for (Record record : queryRecords(name, Type.TXT)) {
            if (record instanceof TXTRecord txt) {
                values.add(String.join("", txt.getStrings()));
            }
        }
        return values;
    }

    /** A lookup that fails on both resolvers after the canary passed is a transient blip, logged by FallbackDnsLookup - treated as empty. */
    private List<Record> queryRecords(String name, int type) {
        return dns.lookup(name, type).records();
    }
}
