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
         * total, not the total. Also true when part of the tree could not be resolved this run
         * (DnsCheck.SPF_WALK is then UNKNOWN in {@code coverage}). */
        boolean spfLookupCountIsLowerBound,
        /** RFC 7505 null MX ({@code MX 0 .}) is the domain's only MX: it declares it accepts no
         * mail at all. Not a dangling MX (the "." target is excluded from that check); exposed so
         * mail-only rules can later be gated on it. */
        boolean nullMx,
        /** Which inputs went UNKNOWN (no resolver answered) and the lookup status behind each
         * single-lookup input - DnsPostureParser skips any rule reading an UNKNOWN input rather
         * than treating it as absent. {@link DnsLookupCoverage#COMPLETE} when built by hand. */
        DnsLookupCoverage coverage,
        /** The MTA-STS policy fetch classified - null when built by hand, in which case
         * {@code mtaStsPolicyFilePresent} alone is authoritative. See MtaStsPolicyCheck. */
        MtaStsPolicyCheck.Outcome mtaStsPolicy,
        /** The organizational domain whose {@code _dmarc} record was consulted because the target
         * itself has none (RFC 7489 6.6.3 policy discovery) - null when no fallback lookup was made:
         * the target is its own organizational domain, it has a record of its own, or its own
         * lookup failed. {@link DnsCheck#DMARC_ORG} carries that lookup's status. */
        String dmarcOrgDomain,
        /** TXT values at {@code _dmarc.<dmarcOrgDomain>} - empty when no fallback lookup was made. */
        List<String> orgDmarcTxtRecords,
        /** The name whose CAA RRset governs the target (RFC 8659 tree climb) - null when none was
         * found at the target or any parent up to its registrable domain. */
        String caaFoundAt,
        /** Every name the CAA climb asked, nearest first - empty when built by hand. */
        List<String> caaNamesChecked,
        /** The zone apex DNSKEY and SOA were read at (see ZoneApexFinder) - null when built by
         * hand, in which case the target hostname is assumed to be the apex. */
        String zoneApex) {

    public DnsRecords {
        coverage = coverage == null ? DnsLookupCoverage.COMPLETE : coverage;
        orgDmarcTxtRecords = orgDmarcTxtRecords == null ? List.of() : List.copyOf(orgDmarcTxtRecords);
        caaNamesChecked = caaNamesChecked == null ? List.of() : List.copyOf(caaNamesChecked);
    }

    /** The shape this record had before the registrable-domain fields existed - target assumed to be its own apex. */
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
            Long soaRetrySeconds,
            boolean spfLookupCountIsLowerBound,
            boolean nullMx,
            DnsLookupCoverage coverage,
            MtaStsPolicyCheck.Outcome mtaStsPolicy) {
        this(
                txtRecords, dmarcTxtRecords, caaPresent, dnskeyPresent, mtaStsTxtPresent, mtaStsPolicyFilePresent,
                tlsRptTxtPresent, bimiTxtPresent, dkimSelectorsFound, wildcardDnsDetected, danglingMxHosts,
                danglingSpfIncludes, soaSerial, spfLookupCount, dkimRawTxtFound, spfUsesPtrMechanism,
                soaRefreshSeconds, soaRetrySeconds, spfLookupCountIsLowerBound, nullMx, coverage, mtaStsPolicy,
                null, List.of(), null, List.of(), null);
    }

    /** The shape this record had before the tri-state lookup fields existed - every input answered. */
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
            Long soaRetrySeconds,
            boolean spfLookupCountIsLowerBound) {
        this(
                txtRecords, dmarcTxtRecords, caaPresent, dnskeyPresent, mtaStsTxtPresent, mtaStsPolicyFilePresent,
                tlsRptTxtPresent, bimiTxtPresent, dkimSelectorsFound, wildcardDnsDetected, danglingMxHosts,
                danglingSpfIncludes, soaSerial, spfLookupCount, dkimRawTxtFound, spfUsesPtrMechanism,
                soaRefreshSeconds, soaRetrySeconds, spfLookupCountIsLowerBound, false, DnsLookupCoverage.COMPLETE,
                null);
    }

    /** The same record with a different coverage - for tests exercising UNKNOWN inputs. */
    DnsRecords withCoverage(DnsLookupCoverage newCoverage) {
        return new DnsRecords(
                txtRecords, dmarcTxtRecords, caaPresent, dnskeyPresent, mtaStsTxtPresent, mtaStsPolicyFilePresent,
                tlsRptTxtPresent, bimiTxtPresent, dkimSelectorsFound, wildcardDnsDetected, danglingMxHosts,
                danglingSpfIncludes, soaSerial, spfLookupCount, dkimRawTxtFound, spfUsesPtrMechanism,
                soaRefreshSeconds, soaRetrySeconds, spfLookupCountIsLowerBound, nullMx, newCoverage, mtaStsPolicy,
                dmarcOrgDomain, orgDmarcTxtRecords, caaFoundAt, caaNamesChecked, zoneApex);
    }

    /** The same record with the registrable-domain fields set - for parser tests of sub-domain targets. */
    DnsRecords withRegistrableContext(
            String newDmarcOrgDomain,
            List<String> newOrgDmarcTxtRecords,
            String newCaaFoundAt,
            List<String> newCaaNamesChecked,
            String newZoneApex) {
        return new DnsRecords(
                txtRecords, dmarcTxtRecords, caaPresent, dnskeyPresent, mtaStsTxtPresent, mtaStsPolicyFilePresent,
                tlsRptTxtPresent, bimiTxtPresent, dkimSelectorsFound, wildcardDnsDetected, danglingMxHosts,
                danglingSpfIncludes, soaSerial, spfLookupCount, dkimRawTxtFound, spfUsesPtrMechanism,
                soaRefreshSeconds, soaRetrySeconds, spfLookupCountIsLowerBound, nullMx, coverage, mtaStsPolicy,
                newDmarcOrgDomain, newOrgDmarcTxtRecords, newCaaFoundAt, newCaaNamesChecked, newZoneApex);
    }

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
