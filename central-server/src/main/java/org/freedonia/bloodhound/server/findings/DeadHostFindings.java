package org.freedonia.bloodhound.server.findings;

import java.util.Locale;
import java.util.Set;
import org.freedonia.bloodhound.server.compound.AssetHostKey;

/**
 * Which open findings on a host that no longer resolves in DNS can be closed. Pure; the SQL that
 * finds candidate rows and closes them is {@link DeadHostFindingCloser}.
 *
 * <p>Why this exists: per-host fan-out only queues jobs for active subdomains
 * (SubdomainRepository#findHostnamesForFanout), and reconciliation only resolves findings on
 * hosts a job actually scanned (the per-host scan_scope of Tier 2 jobs, {@link CoveredHosts} for
 * Tier 1 fan-out). A host that stops resolving is in nobody's scope, so every finding the
 * scanners had raised on it stayed OPEN forever, inflating scores and counts.
 *
 * <p>Only findings from {@link #ELIGIBLE_MODULES} are eligible:
 * <ul>
 *   <li>{@link #RESOLUTION_DEPENDENT_MODULES}: modules that can only produce a finding by connecting
 *       to the host, so a host with no address cannot still have the problem they report;</li>
 *   <li>{@link #HOST_DATA_DERIVED_MODULES}: findings synthesised centrally from data stored about
 *       the host. CVE_CORRELATION and EOL_CORRELATION read the host's fingerprints row, which
 *       {@link DeadHostFindingCloser} deletes in the same transaction (so they are not re-created
 *       on the next scheduler tick); BOTNET_CORRELATION reads subdomains.current_ip_addresses of
 *       active subdomains only (TargetIpRepository), so a dead host is already outside its input,
 *       but it has no stale-cleanup path of its own and would otherwise keep the finding forever.
 *       TECH_FINGERPRINT itself emits no findings today; it is listed so any it ever emits follow
 *       its fingerprints.</li>
 * </ul>
 * Everything else is left alone:
 * <ul>
 *   <li>SUBDOMAIN_ENUM (SUBDOMAIN_STALE_NOT_RESOLVING is the "host is gone" finding itself;
 *       SUBDOMAIN_NEW_UNEXPECTED resolves itself) and SUBDOMAIN_TAKEOVER_CHECK
 *       (SUBDOMAIN_DANGLING_CNAME, SUBDOMAIN_NS_DELEGATION_TAKEOVER,
 *       EXPOSURE_CLOUD_BUCKET_PUBLIC_LISTING): a dangling CNAME is exactly a name whose A/AAAA
 *       lookup ends in NXDOMAIN, which SubdomainDnsResolver reports as not resolving - so on these
 *       hosts those findings are a live takeover risk, not a stale one.</li>
 *   <li>DNS_POSTURE and DNS_ZONE_EXPLOIT (DNS_MX_TO_DANGLING_HOST, DNS_SPF_INCLUDE_DANGLING, DMARC/
 *       SPF/zone findings): about DNS records, which can outlive the host's addresses.</li>
 *   <li>COMPOUND_ANALYSIS: recomputed from the open findings at the end of every run, so it
 *       follows the findings closed here on its own.</li>
 *   <li>DOCUMENT_METADATA: reconciled target-wide already (CoveredHosts), so it heals itself.</li>
 *   <li>WHOIS, BREACH_CORRELATION, TYPOSQUAT_MONITOR, APP_STORE_MONITOR, BUCKET_BRUTE_FORCE,
 *       GITHUB_SECRET_SEARCH, CT monitoring: not about a subdomain's reachability at all.</li>
 * </ul>
 * Within the eligible modules, any rule about takeovers or dangling records
 * ({@link #isExemptRule}) also stays open: nuclei ships takeover templates
 * ({@code NUCLEI_<template>-takeover...}, {@code NUCLEI_detect-dangling-cname}) whose whole
 * point is a name that no longer resolves.
 *
 * <p>A finding belongs to a dead host only when the host its affected_asset literally names
 * ({@link AssetHostKey#literalHost}, the parser CompoundRiskEngine joins findings on) is exactly
 * that host: {@code old.example.com}, {@code old.example.com:443}, {@code old.example.com: sid},
 * {@code https://old.example.com/path?q} all do; {@code not-old.example.com},
 * {@code old.example.com.evil.test} and {@code https://cdn.example.net/old.example.com} do not.
 * An asset whose host can't be read is never matched.
 */
public final class DeadHostFindings {

    /** Modules whose findings can only exist while the host answers on the network. */
    public static final Set<String> RESOLUTION_DEPENDENT_MODULES = Set.of(
            "HTTP_HEADERS",
            "TLS_ANALYSIS",
            "PORT_SCAN_LIGHT",
            "PORT_SCAN_DEEP",
            "ZAP_ACTIVE_SCAN",
            "NUCLEI_SCAN",
            "EXPOSURE_CHECKS");

    /**
     * Modules whose findings are synthesised from stored data about the host (fingerprints, or the
     * IPs of active subdomains) - see the class comment for why closing them cannot flap.
     */
    public static final Set<String> HOST_DATA_DERIVED_MODULES =
            Set.of("TECH_FINGERPRINT", "CVE_CORRELATION", "EOL_CORRELATION", "BOTNET_CORRELATION");

    /** Every module whose open findings on a dead host may be closed. */
    public static final Set<String> ELIGIBLE_MODULES = union(RESOLUTION_DEPENDENT_MODULES, HOST_DATA_DERIVED_MODULES);

    private static Set<String> union(Set<String> a, Set<String> b) {
        Set<String> out = new java.util.HashSet<>(a);
        out.addAll(b);
        return Set.copyOf(out);
    }

    /** What the UI shows as the reason a finding closed this way. */
    public static final String STATUS_REASON = "Host no longer resolves in DNS; closed automatically";

    static final String STALE_RULE = "SUBDOMAIN_STALE_NOT_RESOLVING";

    private DeadHostFindings() {}

    /**
     * Whether an open finding may be closed because {@code deadHost} no longer resolves.
     *
     * @param deadHost lowercase, no trailing dot
     */
    public static boolean closes(String moduleType, String ruleId, String affectedAsset, String deadHost) {
        if (moduleType == null || !ELIGIBLE_MODULES.contains(moduleType) || isExemptRule(ruleId)) {
            return false;
        }
        String host = hostOf(affectedAsset);
        return host != null && host.equals(deadHost);
    }

    /** Takeover / dangling-record findings and the stale finding itself: live risks on a name that doesn't resolve. */
    static boolean isExemptRule(String ruleId) {
        if (ruleId == null) {
            return true;
        }
        String upper = ruleId.toUpperCase(Locale.ROOT);
        return upper.equals(STALE_RULE) || upper.contains("TAKEOVER") || upper.contains("DANGLING");
    }

    /**
     * The hostname {@code affectedAsset} names, lowercase without a trailing dot, or null when it
     * can't be told: blank, no dot (a legacy bare cookie name), or anything left with characters
     * no hostname has.
     */
    static String hostOf(String affectedAsset) {
        if (affectedAsset == null || affectedAsset.isBlank()) {
            return null;
        }
        String host = AssetHostKey.literalHost(affectedAsset);
        if (host.isEmpty() || !host.contains(".") || !host.chars().allMatch(DeadHostFindings::hostnameChar)) {
            return null;
        }
        return host;
    }

    private static boolean hostnameChar(int c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
    }

    /** The form {@link #closes} expects a dead host in. */
    public static String normalise(String host) {
        String h = host.trim().toLowerCase(Locale.ROOT);
        return h.endsWith(".") ? h.substring(0, h.length() - 1) : h;
    }
}
