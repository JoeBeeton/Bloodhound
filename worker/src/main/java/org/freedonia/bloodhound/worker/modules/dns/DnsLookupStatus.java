package org.freedonia.bloodhound.worker.modules.dns;

import java.util.LinkedHashMap;
import java.util.Map;
import org.freedonia.bloodhound.worker.modules.common.FallbackDnsLookup;
import org.xbill.DNS.Type;

/**
 * What one DNS query returned, kept so a "missing" finding can show its work: which name was
 * asked, whether it was NXDOMAIN or an empty NOERROR, and which resolver said so. Several of
 * these rules used to fire with empty evidence, which left nothing to check a disputed finding
 * against.
 */
public record DnsLookupStatus(
        String name, String type, FallbackDnsLookup.Outcome outcome, int recordsReturned, String resolver) {

    static DnsLookupStatus of(String name, int type, FallbackDnsLookup.Answer answer) {
        return new DnsLookupStatus(name, Type.string(type), answer.outcome(), answer.records().size(), answer.resolver());
    }

    public boolean answered() {
        return outcome != FallbackDnsLookup.Outcome.FAILED;
    }

    /** "name TYPE" - how an UNKNOWN lookup is listed in module metadata and logs. */
    String describe() {
        return name + " " + type;
    }

    Map<String, Object> evidence() {
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("queriedName", name);
        evidence.put("recordType", type);
        evidence.put("rcode", outcome == FallbackDnsLookup.Outcome.NXDOMAIN ? "NXDOMAIN" : "NOERROR");
        evidence.put("recordsReturned", recordsReturned);
        if (resolver != null) {
            evidence.put("resolver", resolver);
        }
        return Map.copyOf(evidence);
    }
}
