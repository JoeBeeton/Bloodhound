package org.freedonia.bloodhound.worker.modules.subdomain;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import org.freedonia.bloodhound.worker.modules.common.DnsLookup;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup.Answer;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup.Outcome;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.MXRecord;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

/**
 * Bounded, concurrent A/AAAA/CNAME/NS/MX resolution for batches of hostnames (dozens to
 * thousands per target), with a per-host answer that keeps three states apart: the name has
 * records ({@link Status#FOUND}), it definitively has none - NXDOMAIN or NODATA -
 * ({@link Status#ABSENT}), or no resolver gave an answer ({@link Status#UNKNOWN}).
 *
 * <p>Why the third state matters: this class used to catch every failure and run
 * {@code Lookup.run() == null}, so a SERVFAIL, a timeout or its own future timeout all became an
 * empty list. Downstream that empty list was "this subdomain no longer resolves" (a
 * SUBDOMAIN_STALE_NOT_RESOLVING finding, the host marked inactive and dropped from that cycle's
 * Tier 1/2 fan-out), "this typosquat candidate is unregistered" (resolving its open finding), or
 * "no CNAME/NS, nothing to take over" (resolving an open CRITICAL takeover finding) - each
 * recreated on the next healthy run with its triage state lost.
 *
 * <p>Resolution goes through {@link FallbackDnsLookup} (Cloudflare first, then the platform
 * resolver) over UDP - A/AAAA/CNAME/NS/MX answers are small, and dnsjava retries over TCP by
 * itself on a truncated reply. This class used to carry its own copy of that fallback, which
 * retried on the system resolver whenever the public one came back EMPTY: the original diagnosis
 * was a VPN's DNS-leak protection silently dropping UDP/53 to 1.1.1.1, and with only
 * {@code records == null} to go on, "dropped in transit" and NXDOMAIN looked the same, so an
 * empty answer was the only trigger available. A dropped query is a timeout, which dnsjava
 * reports as TRY_AGAIN - FallbackDnsLookup's FAILED - so retrying only on FAILED still covers
 * that case, and a genuine NXDOMAIN/NODATA from a public resolver is the external view of the
 * name this scanner is meant to report on; asking the platform resolver to second-guess it bought
 * nothing but an extra query per dead host.
 */
public class SubdomainDnsResolver {

    /** What one host's lookup established - see the class javadoc. */
    public enum Status {
        FOUND,
        ABSENT,
        UNKNOWN
    }

    /**
     * One host's answer. {@code value} is the parsed records for FOUND (which can still be an
     * empty list - an MX set holding only a null MX) and null otherwise.
     */
    public record HostAnswer<T>(Status status, T value) {
        private static final HostAnswer<?> UNKNOWN_ANSWER = new HostAnswer<>(Status.UNKNOWN, null);
        private static final HostAnswer<?> ABSENT_ANSWER = new HostAnswer<>(Status.ABSENT, null);

        public static <T> HostAnswer<T> found(T value) {
            return new HostAnswer<>(Status.FOUND, value);
        }

        @SuppressWarnings("unchecked")
        public static <T> HostAnswer<T> absent() {
            return (HostAnswer<T>) ABSENT_ANSWER;
        }

        @SuppressWarnings("unchecked")
        public static <T> HostAnswer<T> unknown() {
            return (HostAnswer<T>) UNKNOWN_ANSWER;
        }

        public boolean isUnknown() {
            return status == Status.UNKNOWN;
        }

        public boolean isFound() {
            return status == Status.FOUND;
        }
    }

    private static final int POOL_SIZE = 20;

    /**
     * How long {@link #batch} waits on each host's future. A/AAAA is two queries, each of which
     * can spend FallbackDnsLookup's 4s timeout on both resolvers: 16s worst case before it reports
     * FAILED on its own. The old 5s here was shorter than one public-timeout-then-system-answer
     * round trip, so a slow-but-working resolver read as "does not resolve".
     */
    private static final Duration PER_HOST_WAIT = Duration.ofSeconds(20);

    private final DnsLookup dns;

    public SubdomainDnsResolver() {
        this(new FallbackDnsLookup(false));
    }

    /** For tests: a fake resolver. */
    public SubdomainDnsResolver(DnsLookup dns) {
        this.dns = dns;
    }

    /**
     * A/AAAA for each host: FOUND with the addresses, ABSENT when the name definitively has
     * neither (NXDOMAIN on either query, or NODATA on both), UNKNOWN otherwise.
     */
    public Map<String, HostAnswer<List<String>>> resolveAddresses(Collection<String> hostnames) {
        return batch(hostnames, this::addressesOf);
    }

    /**
     * Addresses only, with ABSENT and UNKNOWN both as an empty list - for callers that use the
     * addresses as best-effort input and never turn their absence into a finding or a liveness
     * decision (FingerprintModule's ASN lookup). Anything that does must use
     * {@link #resolveAddresses}.
     */
    public Map<String, List<String>> resolveAll(Collection<String> hostnames) {
        Map<String, List<String>> results = new LinkedHashMap<>();
        resolveAddresses(hostnames).forEach((host, answer) -> results.put(host, answer.isFound() ? answer.value() : List.of()));
        return results;
    }

    /** The CNAME target per host: FOUND, ABSENT (no CNAME - most hosts) or UNKNOWN. */
    public Map<String, HostAnswer<String>> lookupCnames(Collection<String> hostnames) {
        return batch(hostnames, host -> parsed(dns.lookup(host, Type.CNAME), SubdomainDnsResolver::cnameTarget));
    }

    /** NS targets per host: FOUND, ABSENT (no delegation of its own - most subdomains) or UNKNOWN. */
    public Map<String, HostAnswer<List<String>>> lookupNameServers(Collection<String> hostnames) {
        return batch(hostnames, host -> parsed(dns.lookup(host, Type.NS), SubdomainDnsResolver::nsTargets));
    }

    /** MX targets per host (null MX dropped): FOUND, ABSENT or UNKNOWN. */
    public Map<String, HostAnswer<List<String>>> lookupMxHosts(Collection<String> hostnames) {
        return batch(hostnames, host -> parsed(dns.lookup(host, Type.MX), SubdomainDnsResolver::mxTargets));
    }

    private HostAnswer<List<String>> addressesOf(String hostname) {
        Answer a = dns.lookup(hostname, Type.A);
        Answer aaaa = dns.lookup(hostname, Type.AAAA);
        List<String> ips = new ArrayList<>(addresses(a));
        ips.addAll(addresses(aaaa));
        if (!ips.isEmpty()) {
            // Either family answering is enough to call the host live, even if the other failed.
            return HostAnswer.found(List.copyOf(ips));
        }
        // NXDOMAIN is about the name, not the type: one NXDOMAIN settles it whatever the other
        // query did. NODATA is per type, so it takes both to say "no addresses at all".
        if (a.outcome() == Outcome.NXDOMAIN || aaaa.outcome() == Outcome.NXDOMAIN) {
            return HostAnswer.absent();
        }
        if (a.answered() && aaaa.answered()) {
            return HostAnswer.absent();
        }
        return HostAnswer.unknown();
    }

    private static <T> HostAnswer<T> parsed(Answer answer, Function<List<Record>, T> parse) {
        return switch (answer.outcome()) {
            case RECORDS -> HostAnswer.found(parse.apply(answer.records()));
            case NXDOMAIN, NODATA -> HostAnswer.absent();
            case FAILED -> HostAnswer.unknown();
        };
    }

    private static List<String> addresses(Answer answer) {
        List<String> ips = new ArrayList<>();
        for (Record record : answer.records()) {
            if (record instanceof ARecord a) {
                ips.add(a.getAddress().getHostAddress());
            } else if (record instanceof AAAARecord aaaa) {
                ips.add(aaaa.getAddress().getHostAddress());
            }
        }
        return ips;
    }

    private static String cnameTarget(List<Record> records) {
        for (Record record : records) {
            if (record instanceof CNAMERecord cname) {
                return cname.getTarget().toString(true);
            }
        }
        return null;
    }

    private static List<String> nsTargets(List<Record> records) {
        List<String> nameservers = new ArrayList<>();
        for (Record record : records) {
            if (record instanceof NSRecord ns) {
                nameservers.add(ns.getTarget().toString(true));
            }
        }
        return List.copyOf(nameservers);
    }

    private static List<String> mxTargets(List<Record> records) {
        List<String> targets = new ArrayList<>();
        for (Record record : records) {
            // A null MX ("MX 0 .", RFC 7505) is a domain explicitly declaring it accepts NO
            // mail - common on parked/for-sale domains. Counting its "." target as a mail
            // host made every such domain look mail-enabled (e.g. typosquat MX findings).
            if (record instanceof MXRecord mx && !mx.getTarget().equals(Name.root)) {
                targets.add(mx.getTarget().toString(true));
            }
        }
        return List.copyOf(targets);
    }

    /**
     * Runs {@code lookup} for every host on a bounded pool. A host whose lookup throws or
     * overruns {@link #PER_HOST_WAIT} is UNKNOWN - never ABSENT: we did not hear back, which says
     * nothing about the name. A FOUND answer whose parse came back null (a CNAME query answered
     * with something other than a CNAME record) is treated as ABSENT.
     */
    private <T> Map<String, HostAnswer<T>> batch(Collection<String> hostnames, Function<String, HostAnswer<T>> lookup) {
        if (hostnames.isEmpty()) {
            return Map.of();
        }
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(POOL_SIZE, hostnames.size()));
        try {
            Map<String, Future<HostAnswer<T>>> futures = new LinkedHashMap<>();
            for (String hostname : hostnames) {
                futures.put(hostname, pool.submit(() -> lookup.apply(hostname)));
            }
            Map<String, HostAnswer<T>> results = new LinkedHashMap<>();
            for (Map.Entry<String, Future<HostAnswer<T>>> entry : futures.entrySet()) {
                HostAnswer<T> answer;
                try {
                    answer = entry.getValue().get(PER_HOST_WAIT.toMillis(), TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    answer = HostAnswer.unknown();
                } catch (Exception e) {
                    answer = HostAnswer.unknown();
                }
                if (answer == null || (answer.isFound() && answer.value() == null)) {
                    answer = answer == null ? HostAnswer.unknown() : HostAnswer.absent();
                }
                results.put(entry.getKey(), answer);
            }
            return results;
        } finally {
            pool.shutdownNow();
        }
    }
}
