package org.freedonia.bloodhound.worker.modules.dns;

import java.util.List;

/** Raw fetch output for one hostname - no interpretation yet, see DnsPostureParser. */
public record DnsRecords(
        List<String> txtRecords,
        List<String> dmarcTxtRecords,
        boolean caaPresent,
        boolean dnskeyPresent,
        boolean mtaStsTxtPresent,
        boolean mtaStsPolicyFilePresent,
        boolean tlsRptTxtPresent,
        boolean bimiTxtPresent,
        List<String> dkimSelectorsFound,
        boolean wildcardDnsDetected,
        List<String> danglingMxHosts,
        List<String> danglingSpfIncludes,
        Long soaSerial,
        /** Total RFC 7208 4.6.4 "lookup" mechanisms (include/a/mx/ptr/exists/redirect) across the
         * full recursive SPF evaluation chain - null when there's no SPF record to evaluate at all
         * (DNS_SPF_MISSING already covers that case separately). See SpfWalker#walk. */
        Integer spfLookupCount,
        /** Each found selector's own raw TXT value, same order/count as dkimSelectorsFound - the
         * input to DkimKeyAnalyzer's weak-RSA-key check. Kept as a separate parallel list rather
         * than widening dkimSelectorsFound's element type, so every existing call site that only
         * cares about selector names (DNS_DKIM_NOT_DETECTED's own "found anything at all" check)
         * is unaffected. */
        List<String> dkimRawTxtFound,
        /** Whether any mechanism anywhere in the full recursive SPF chain was ptr/ptr: - see
         * SpfWalker#walk. False (not null) when there's no SPF record at all, same as
         * every other SPF-chain boolean here - DNS_SPF_MISSING already covers that case. */
        boolean spfUsesPtrMechanism,
        /** SOA refresh/retry, in seconds - both null together with soaSerial when there's no SOA
         * record. RFC 1912 2.2's own input: retry should be smaller than refresh, since retry is
         * how often a secondary nameserver re-attempts a FAILED refresh - a retry value equal to
         * or larger than refresh means a secondary that misses one refresh gets no extra chances
         * before the next scheduled one anyway, defeating retry's whole purpose. */
        Long soaRefreshSeconds,
        Long soaRetrySeconds,
        /** True when the recursive SPF walk stopped at its query/time budget before visiting the
         * whole include tree (see SpfWalker) - spfLookupCount is then a lower bound on the real
         * total, not the total. Never true for a record that is valid under RFC 7208. */
        boolean spfLookupCountIsLowerBound) {

    /** The shape this record had before {@code spfLookupCountIsLowerBound} existed - for the (many) callers and tests with an exact count. */
    public DnsRecords(
            List<String> txtRecords,
            List<String> dmarcTxtRecords,
            boolean caaPresent,
            boolean dnskeyPresent,
            boolean mtaStsTxtPresent,
            boolean mtaStsPolicyFilePresent,
            boolean tlsRptTxtPresent,
            boolean bimiTxtPresent,
            List<String> dkimSelectorsFound,
            boolean wildcardDnsDetected,
            List<String> danglingMxHosts,
            List<String> danglingSpfIncludes,
            Long soaSerial,
            Integer spfLookupCount,
            List<String> dkimRawTxtFound,
            boolean spfUsesPtrMechanism,
            Long soaRefreshSeconds,
            Long soaRetrySeconds) {
        this(
                txtRecords, dmarcTxtRecords, caaPresent, dnskeyPresent, mtaStsTxtPresent, mtaStsPolicyFilePresent,
                tlsRptTxtPresent, bimiTxtPresent, dkimSelectorsFound, wildcardDnsDetected, danglingMxHosts,
                danglingSpfIncludes, soaSerial, spfLookupCount, dkimRawTxtFound, spfUsesPtrMechanism,
                soaRefreshSeconds, soaRetrySeconds, false);
    }
}
