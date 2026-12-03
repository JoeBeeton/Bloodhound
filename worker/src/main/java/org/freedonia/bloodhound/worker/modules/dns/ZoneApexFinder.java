package org.freedonia.bloodhound.worker.modules.dns;

import java.util.ArrayList;
import java.util.List;
import org.freedonia.bloodhound.common.net.RegistrableDomains;
import org.freedonia.bloodhound.worker.modules.common.DnsLookup;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup;
import org.xbill.DNS.NSRecord;
import org.xbill.DNS.Record;
import org.xbill.DNS.SOARecord;
import org.xbill.DNS.Type;

/**
 * Finds the apex of the DNS zone that contains a target. Zone-level facts - DNSKEY (DNSSEC), the
 * SOA timers, the NS set the lame-delegation and AXFR checks probe - exist only at a zone apex, so
 * asking for them at a non-apex target such as {@code app.example.com} gets NODATA however the
 * zone is configured: DNSSEC_NOT_ENABLED fired on every sub-domain target of a fully signed zone,
 * and the SOA and NS checks silently saw nothing.
 *
 * <p>The climb asks for SOA at the target and each parent, nearest first, and the first name that
 * owns an SOA record is the zone cut. It stops at the target's ICANN registrable domain (see
 * {@link RegistrableDomains#registrableDomain}): a registrable domain is always delegated, so it
 * is the apex when nothing below it is, and climbing further would ask about the registry's
 * zone. The owner check matters: a CNAME'd target's SOA query is answered by following the alias,
 * which returns the alias target's zone SOA under a different owner name - a name holding a
 * CNAME can never be a zone apex itself.
 *
 * <p>A failed SOA lookup is followed by an NS lookup at the same name: a name owning an NS
 * RRset is a zone cut by definition, and "NS answers, SOA does not" is exactly what a zone with
 * lame or refusing nameservers looks like - the very zone DNS_NS_LAME_DELEGATION exists to
 * report, so it must not be skipped as "can't tell". A name whose NS lookup also fails, below the
 * bound, makes the result ambiguous: it may be a delegated sub-zone, so whatever sits above it
 * cannot be assumed to be the containing zone. Callers treat an ambiguous result as UNKNOWN for
 * every zone-level rule rather than evaluating the wrong zone. A failure at the bound itself is
 * not ambiguous - the bound is the apex by default - and is reported through
 * {@link Result#apexSoa()} like any other failed SOA lookup.
 */
final class ZoneApexFinder {

    /**
     * @param apex the zone apex found, or the registrable domain when no name below it owns an SOA
     * @param apexSoa the SOA lookup at {@code apex} (records, a negative answer, or FAILED)
     * @param ambiguousLookups SOA lookups below the bound that got no answer - non-empty means the
     *     zone cut could not be located
     */
    record Result(String apex, FallbackDnsLookup.Answer apexSoa, List<String> ambiguousLookups) {
        Result {
            ambiguousLookups = List.copyOf(ambiguousLookups);
        }

        boolean ambiguous() {
            return !ambiguousLookups.isEmpty();
        }

        SOARecord soa() {
            for (Record record : apexSoa.records()) {
                if (record instanceof SOARecord soa) {
                    return soa;
                }
            }
            return null;
        }
    }

    private ZoneApexFinder() {}

    static Result find(DnsLookup dns, String hostname) {
        String host = RegistrableDomains.normalize(hostname);
        String bound = RegistrableDomains.registrableDomain(host).orElse(host);
        List<String> names = RegistrableDomains.selfAndAncestors(host, bound);
        List<String> failedBelowBound = new ArrayList<>();
        FallbackDnsLookup.Answer boundAnswer = FallbackDnsLookup.Answer.FAILED;
        for (int i = 0; i < names.size(); i++) {
            String name = names.get(i);
            FallbackDnsLookup.Answer answer = dns.lookup(name, Type.SOA);
            if (ownsSoa(answer, name)) {
                return new Result(name, answer, failedBelowBound);
            }
            boolean isBound = i == names.size() - 1;
            if (!answer.answered()) {
                FallbackDnsLookup.Answer ns = dns.lookup(name, Type.NS);
                if (owns(ns, name, NSRecord.class)) {
                    return new Result(name, answer, failedBelowBound);
                }
                if (!ns.answered() && !isBound) {
                    failedBelowBound.add(name + " SOA");
                }
            }
            if (isBound) {
                boundAnswer = answer;
            }
        }
        // Nothing owned an SOA (a CNAME'd bound, or an odd test fixture): the registrable domain is
        // still the best answer, but only its own records count as its SOA.
        FallbackDnsLookup.Answer apexSoa = boundAnswer.answered()
                ? new FallbackDnsLookup.Answer(
                        List.of(), boundAnswer.isEmpty() ? boundAnswer.outcome() : FallbackDnsLookup.Outcome.NODATA,
                        boundAnswer.resolver())
                : boundAnswer;
        return new Result(bound, apexSoa, failedBelowBound);
    }

    private static boolean ownsSoa(FallbackDnsLookup.Answer answer, String name) {
        return owns(answer, name, SOARecord.class);
    }

    private static boolean owns(FallbackDnsLookup.Answer answer, String name, Class<? extends Record> type) {
        for (Record record : answer.records()) {
            if (type.isInstance(record) && record.getName().toString(true).equalsIgnoreCase(name)) {
                return true;
            }
        }
        return false;
    }
}
