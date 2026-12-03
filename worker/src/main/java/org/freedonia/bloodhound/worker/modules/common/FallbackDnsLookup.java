package org.freedonia.bloodhound.worker.modules.common;

import java.net.UnknownHostException;
import java.time.Duration;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xbill.DNS.Lookup;
import org.xbill.DNS.Record;
import org.xbill.DNS.Resolver;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.TextParseException;

/**
 * One DNS lookup path for the fetchers that used to each hardcode Cloudflare's 1.1.1.1 as
 * their only resolver (DnsRecordFetcher, DnsZoneFetcher, AsnFetcher, and SubdomainDnsResolver,
 * which grew its own retry-on-empty copy of this fallback first - see its javadoc for the
 * original diagnosis and why retrying only on FAILED still covers it).
 *
 * <p>Two things the old pattern got wrong, both found by a rules audit of the live findings:
 *
 * <ol>
 *   <li>No fallback. On a host whose VPN/firewall policy blocks direct port-53 traffic to
 *       public resolvers (this deployment: every query to 1.1.1.1/8.8.8.8/9.9.9.9 is refused
 *       outright, TCP and UDP), the only resolver that works is the platform one - Docker's
 *       embedded 127.0.0.11 forwarding to the host's stub. The original reason for avoiding it
 *       (SERVFAIL on github.com's large TXT set, NOTIMP on DNSKEY) no longer reproduces: probed
 *       in-container, it now returns all 24 github.com TXT records and cloudflare.com's DNSKEYs
 *       correctly over both UDP and TCP.
 *   <li>Failure was indistinguishable from absence. {@code Lookup.run()} returns null for
 *       "network error" and for "no such record" alike, so an unreachable resolver made every
 *       DNS-posture rule fire at once: 24 of the 25 open DNS findings in this deployment were
 *       SPF/DMARC/CAA/DNSSEC "missing" on domains (barclays.co.uk, americanexpress.com...) that
 *       plainly publish all of them. {@link Answer#answered()} exposes what dnsjava does know -
 *       SUCCESSFUL, HOST_NOT_FOUND and TYPE_NOT_FOUND are real answers; UNRECOVERABLE and
 *       TRY_AGAIN are not - so callers can refuse to turn "unknown" into "missing".
 * </ol>
 *
 * <p>For two months that distinction was only consulted by DnsRecordFetcher's NS canary: every
 * later query in the same job still read {@code records()} alone, so one SERVFAIL on
 * {@code _dmarc.<domain>} after a healthy canary was a HIGH "DMARC missing". {@link Answer} now
 * carries the full {@link Outcome} (and which resolver gave it) so each caller can keep
 * present / definitively-absent / unknown apart all the way to the rule that reads it.
 */
public final class FallbackDnsLookup implements DnsLookup {

    private static final Logger log = LoggerFactory.getLogger(FallbackDnsLookup.class);
    private static final String PUBLIC_RESOLVER = "1.1.1.1";
    private static final Duration TIMEOUT = Duration.ofSeconds(4);

    /** Label for {@link Answer#resolver()} when the public resolver answered. */
    public static final String RESOLVER_PUBLIC = "public (" + PUBLIC_RESOLVER + ")";

    /** Label for {@link Answer#resolver()} when only the platform resolver answered. */
    public static final String RESOLVER_SYSTEM = "system";

    /**
     * What the resolver said, one level finer than answered/failed. NXDOMAIN and NODATA are both
     * "the record is absent", but they are different facts about the name (it does not exist at
     * all vs it exists without this type), and a "missing" finding's evidence can say which.
     */
    public enum Outcome {
        /** NOERROR with at least one record of the queried type (possibly via a CNAME chain). */
        RECORDS,
        /** The name does not exist (or was not a valid DNS name to begin with). */
        NXDOMAIN,
        /** The name exists but has no records of the queried type. */
        NODATA,
        /** No resolver gave any answer: SERVFAIL, REFUSED, timeout or network error on every path. */
        FAILED
    }

    /**
     * @param resolver which resolver produced the answer ({@link #RESOLVER_PUBLIC} or
     *     {@link #RESOLVER_SYSTEM}), null when {@code outcome} is FAILED or no resolver was asked
     */
    public record Answer(List<Record> records, Outcome outcome, String resolver) {
        public static final Answer FAILED = new Answer(List.of(), Outcome.FAILED, null);

        /** False only when neither resolver produced any authoritative-or-negative answer. */
        public boolean answered() {
            return outcome != Outcome.FAILED;
        }

        public boolean isEmpty() {
            return records.isEmpty();
        }

        /** A definitive answer with records in it. */
        public static Answer records(List<Record> records, String resolver) {
            return new Answer(List.copyOf(records), records.isEmpty() ? Outcome.NODATA : Outcome.RECORDS, resolver);
        }

        public static Answer nxdomain(String resolver) {
            return new Answer(List.of(), Outcome.NXDOMAIN, resolver);
        }

        public static Answer nodata(String resolver) {
            return new Answer(List.of(), Outcome.NODATA, resolver);
        }
    }

    private final Resolver primary;
    private final Resolver system;

    /** @param tcp query over TCP (no response-size limit - needed for large apex TXT sets) */
    public FallbackDnsLookup(boolean tcp) {
        this.primary = configure(newPublicResolver(), tcp);
        this.system = configure(newSystemResolver(), tcp);
    }

    private static SimpleResolver newPublicResolver() {
        try {
            return new SimpleResolver(PUBLIC_RESOLVER);
        } catch (UnknownHostException e) {
            throw new IllegalStateException("failed to configure DNS resolver " + PUBLIC_RESOLVER, e);
        }
    }

    /** Whatever this environment's platform DNS config points at - null if dnsjava can't find one at all. */
    private static SimpleResolver newSystemResolver() {
        try {
            return new SimpleResolver();
        } catch (UnknownHostException | IllegalArgumentException e) {
            log.warn("no system DNS resolver available for fallback: {}", e.getMessage());
            return null;
        }
    }

    private static Resolver configure(SimpleResolver resolver, boolean tcp) {
        if (resolver == null) {
            return null;
        }
        resolver.setTCP(tcp);
        resolver.setTimeout(TIMEOUT);
        return resolver;
    }

    @Override
    public Answer lookup(String name, int type) {
        Answer fromPrimary = run(name, type, primary, RESOLVER_PUBLIC);
        if (fromPrimary.answered() || system == null) {
            return fromPrimary;
        }
        Answer fromSystem = run(name, type, system, RESOLVER_SYSTEM);
        if (!fromSystem.answered()) {
            log.warn("DNS lookup {} type {} failed on both the public and the system resolver", name, type);
        }
        return fromSystem;
    }

    private static Answer run(String name, int type, Resolver resolver, String label) {
        if (resolver == null) {
            return Answer.FAILED;
        }
        try {
            Lookup lookup = new Lookup(name, type);
            lookup.setResolver(resolver);
            Record[] records = lookup.run();
            Outcome outcome = outcomeOf(lookup.getResult());
            if (outcome == Outcome.FAILED) {
                return Answer.FAILED;
            }
            return new Answer(records == null ? List.of() : List.of(records), outcome, label);
        } catch (TextParseException | IllegalArgumentException e) {
            // Malformed name ("_dmarc." + an already-invalid hostname) - a definitive "no records",
            // not a resolver problem. No resolver was asked, so none is credited with the answer.
            return new Answer(List.of(), Outcome.NXDOMAIN, null);
        }
    }

    /** dnsjava's Lookup result code mapped onto {@link Outcome} - see {@link #isDefinitive}. */
    static Outcome outcomeOf(int lookupResult) {
        return switch (lookupResult) {
            case Lookup.SUCCESSFUL -> Outcome.RECORDS;
            case Lookup.HOST_NOT_FOUND -> Outcome.NXDOMAIN;
            case Lookup.TYPE_NOT_FOUND -> Outcome.NODATA;
            default -> Outcome.FAILED;
        };
    }

    /**
     * SUCCESSFUL, HOST_NOT_FOUND (NXDOMAIN) and TYPE_NOT_FOUND (NODATA) are the resolver telling
     * us something about the name; UNRECOVERABLE (network error, SERVFAIL, REFUSED) and TRY_AGAIN
     * (timeout) are it telling us nothing.
     */
    static boolean isDefinitive(int lookupResult) {
        return lookupResult == Lookup.SUCCESSFUL
                || lookupResult == Lookup.HOST_NOT_FOUND
                || lookupResult == Lookup.TYPE_NOT_FOUND;
    }
}
