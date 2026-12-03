package org.freedonia.bloodhound.worker.modules.dns;

/**
 * The inputs DnsPostureParser's rules are computed from, one per lookup (or per group of lookups
 * that feed one rule together). DnsRecordFetcher records each one whose lookup came back UNKNOWN
 * (no resolver answered) in {@link DnsLookupCoverage}, and the parser skips every rule that reads
 * an UNKNOWN input instead of reading it as "absent".
 */
public enum DnsCheck {
    /** Apex TXT: every SPF rule. */
    SPF,
    /** {@code _dmarc.<domain>} TXT: every DMARC rule. */
    DMARC,
    /** {@code _dmarc.<organizational domain>} TXT, asked only when the target is a sub-domain
     * with no record of its own (RFC 7489 6.6.3): every DMARC rule then reads it instead. */
    DMARC_ORG,
    /** The CAA tree climb: UNKNOWN when no name had a CAA RRset and at least one lookup failed. */
    CAA,
    /** DNSKEY at the containing zone's apex - also UNKNOWN when the zone cut could not be located. */
    DNSKEY,
    MTA_STS_TXT,
    /** The HTTPS policy fetch, not a DNS lookup - see MtaStsPolicyCheck. */
    MTA_STS_POLICY,
    TLS_RPT,
    BIMI,
    /** Any of the common-selector DKIM TXT lookups. */
    DKIM,
    /** The apex MX lookup itself. */
    MX,
    /** Any MX target's A/AAAA lookup. */
    MX_TARGETS,
    /** Any top-level SPF {@code include:} target's TXT lookup. */
    SPF_INCLUDES,
    /** Any TXT lookup inside the recursive SPF walk (lookup count / ptr usage). */
    SPF_WALK,
    SOA,
    /** Locating the containing zone's apex (see ZoneApexFinder): UNKNOWN when an SOA lookup below
     * the registrable domain failed. DNSKEY and SOA are then UNKNOWN too. */
    ZONE_CUT,
    /** The random-label wildcard probe. */
    WILDCARD
}
