package org.freedonia.bloodhound.worker.modules.dns;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.freedonia.bloodhound.common.findings.Category;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.findings.Severity;

/**
 * Pure interpretation of already-fetched DNS records into findings - no network calls, fully unit-testable.
 *
 * <p>Every rule reads one or more inputs from {@link DnsRecords}, and any input can be UNKNOWN
 * (see {@link DnsLookupCoverage}): the lookup behind it got no answer from any resolver. A rule
 * whose input is UNKNOWN is skipped - it neither fires nor counts as "checked, fine" - and is
 * listed in {@link Evaluation#unevaluatedRules()}. That second half matters as much as the
 * first: central-server resolves every open finding a run does not re-report, so merely not
 * firing would turn a real, open DNS_DMARC_MISSING into RESOLVED on a transient SERVFAIL and
 * recreate it (with a new first-seen date) on the next run. DnsPostureModule reports the list,
 * and reconciliation leaves those rules' open findings alone.
 *
 * <p>A rule can fire AND be unevaluated in the same run: two MX targets, one confirmed dangling
 * and one whose lookup failed, report the first and protect any open finding on the second.
 */
public final class DnsPostureParser {

    private static final int SPF_MAX_LOOKUPS = 10;

    /** Every rule computed from the apex TXT (SPF) record set. */
    static final Set<String> SPF_RULES = Set.of(
            "DNS_SPF_MISSING", "DNS_SPF_MULTIPLE_RECORDS", "DNS_SPF_TOO_PERMISSIVE", "DNS_SPF_MISSING_ALL_MECHANISM",
            "DNS_SPF_LOOKUP_LIMIT_EXCEEDED", "DNS_SPF_PTR_MECHANISM_DEPRECATED", "DNS_SPF_INCLUDE_DANGLING");

    /** Every rule computed from the _dmarc TXT record set. */
    static final Set<String> DMARC_RULES = Set.of(
            "DNS_DMARC_MISSING", "DNS_DMARC_POLICY_NONE", "EMAIL_DMARC_RUA_MISSING", "EMAIL_DMARC_PCT_BELOW_100",
            "DNS_DMARC_SUBDOMAIN_POLICY_WEAKER");

    private DnsPostureParser() {}

    /**
     * @param unevaluatedRules rules this run could not evaluate because an input was UNKNOWN -
     *     their open findings must be left as they are, not resolved
     */
    public record Evaluation(List<RawFinding> findings, Set<String> unevaluatedRules) {}

    public static List<RawFinding> parse(String hostname, DnsRecords records) {
        return evaluate(hostname, records).findings();
    }

    public static Evaluation evaluate(String hostname, DnsRecords records) {
        List<RawFinding> findings = new ArrayList<>();
        Set<String> unevaluated = new TreeSet<>();
        DnsLookupCoverage coverage = records.coverage();
        String dmarcHost = "_dmarc." + hostname;

        List<String> spfRecords =
                records.txtRecords().stream().filter(t -> t.toLowerCase().startsWith("v=spf1")).toList();
        if (coverage.isUnknown(DnsCheck.SPF)) {
            unevaluated.addAll(SPF_RULES);
        } else if (spfRecords.isEmpty()) {
            findings.add(finding("DNS_SPF_MISSING", Severity.HIGH, hostname, coverage.evidence(DnsCheck.SPF)));
        } else {
            // RFC 7208 4.5: more than one SPF-type TXT record makes the domain's SPF evaluate to
            // PermError regardless of what either record says - "broken", not merely "weak",
            // independent of and worth reporting alongside the permissiveness check below (which
            // still runs against the first record, since that's what most implementations
            // actually read before failing).
            if (spfRecords.size() > 1) {
                findings.add(finding(
                        "DNS_SPF_MULTIPLE_RECORDS", Severity.HIGH, hostname, Map.of("records", spfRecords)));
            }
            String v = spfRecords.get(0).toLowerCase();
            if (v.endsWith("+all") || v.endsWith("?all")) {
                findings.add(finding(
                        "DNS_SPF_TOO_PERMISSIVE", Severity.MEDIUM, hostname, Map.of("record", spfRecords.get(0))));
            } else if (!hasAllOrRedirectMechanism(v)) {
                // RFC 7208 2.6.7: a sender IP matching none of the earlier mechanisms, with no
                // "all" mechanism present at all, evaluates to Neutral - the exact same real-world
                // effect as the explicit ?all case just flagged above, just reached by omission
                // rather than intent. The record's own author plainly meant to restrict senders
                // (otherwise why write any mechanisms at all) but forgot to actually terminate it,
                // so anyone can still spoof mail from this domain with no SPF signal against them.
                // redirect= takes over the all-mechanism's role entirely per RFC 7208 6.1, so a
                // record ending in redirect= is not this gap.
                findings.add(finding(
                        "DNS_SPF_MISSING_ALL_MECHANISM",
                        Severity.MEDIUM,
                        hostname,
                        Map.of("record", spfRecords.get(0))));
            }
            // RFC 7208 4.6.4: more than 10 total include/a/mx/ptr/exists/redirect "lookup"
            // mechanisms across the full recursive chain is a hard PermError - the single most
            // common real-world SPF misconfiguration (chaining several third-party ESP/CRM
            // includes adds up fast), and one a human reading just the top-level record would
            // never notice without actually counting through every nested include.
            if (records.spfLookupCount() != null && records.spfLookupCount() > SPF_MAX_LOOKUPS) {
                // The walk that produces this count stops at a budget on a pathologically large
                // include tree (see SpfWalker). The count is then a floor, and the evidence says
                // so rather than presenting it as the exact figure - the finding itself is no
                // less true: a walk that ran out of budget has by construction already counted
                // several times the limit.
                Map<String, Object> evidence = records.spfLookupCountIsLowerBound()
                        ? Map.of(
                                "lookupCount", records.spfLookupCount(),
                                "limit", SPF_MAX_LOOKUPS,
                                "lookupCountIsLowerBound", true)
                        : Map.of("lookupCount", records.spfLookupCount(), "limit", SPF_MAX_LOOKUPS);
                findings.add(finding("DNS_SPF_LOOKUP_LIMIT_EXCEEDED", Severity.HIGH, hostname, evidence));
            } else if (coverage.isUnknown(DnsCheck.SPF_WALK)) {
                // Part of the include tree went unresolved: the count so far is within the limit,
                // but the uncounted subtree could push it over.
                unevaluated.add("DNS_SPF_LOOKUP_LIMIT_EXCEEDED");
            }
            if (records.spfUsesPtrMechanism()) {
                // RFC 7208 5.5: "SHOULD NOT be used" - slow (a full reverse-then-forward DNS
                // round trip per sender IP), unreliable, and some validators skip evaluating it
                // entirely or treat its mere presence as an automatic fail, independent of the
                // lookup-count limit DNS_SPF_LOOKUP_LIMIT_EXCEEDED already covers.
                findings.add(finding("DNS_SPF_PTR_MECHANISM_DEPRECATED", Severity.LOW, hostname, Map.of()));
            } else if (coverage.isUnknown(DnsCheck.SPF_WALK)) {
                unevaluated.add("DNS_SPF_PTR_MECHANISM_DEPRECATED");
            }
        }

        for (String danglingInclude : records.danglingSpfIncludes()) {
            findings.add(finding(
                    "DNS_SPF_INCLUDE_DANGLING",
                    Severity.HIGH,
                    danglingInclude,
                    Map.of("includeDomain", danglingInclude)));
        }
        if (coverage.isUnknown(DnsCheck.SPF_INCLUDES)) {
            unevaluated.add("DNS_SPF_INCLUDE_DANGLING");
        }

        Optional<String> dmarc = firstDmarcRecord(records.dmarcTxtRecords());
        if (coverage.isUnknown(DnsCheck.DMARC)) {
            unevaluated.addAll(DMARC_RULES);
        } else if (dmarc.isEmpty() && records.dmarcOrgDomain() != null) {
            inheritedDmarcFindings(hostname, records, coverage, findings, unevaluated);
        } else if (dmarc.isEmpty()) {
            findings.add(finding("DNS_DMARC_MISSING", Severity.HIGH, dmarcHost, coverage.evidence(DnsCheck.DMARC)));
        } else {
            String v = dmarc.get().toLowerCase();
            // Independent of the p=none check below - a record can have p=reject and still have
            // nobody watching aggregate reports, or p=none with reports configured. Both gaps
            // matter on their own.
            //
            // A rules-parity review found the old `v.contains("p=none")` substring check had a
            // real false-positive: "p=reject; sp=none" contains the literal substring "p=none"
            // (inside "sp=none"), so a record with a strict main policy and only its SUBDOMAIN
            // policy relaxed would wrongly fire this rule claiming the main policy was none -
            // confusing two already-separately-covered things (this rule vs
            // DNS_DMARC_SUBDOMAIN_POLICY_WEAKER below, which already parses the p=/sp= tags
            // correctly). Parsed via the same tagValue() helper that check already uses.
            if ("none".equals(tagValue(v, "p"))) {
                findings.add(finding("DNS_DMARC_POLICY_NONE", Severity.MEDIUM, dmarcHost, Map.of("record", dmarc.get())));
            }
            if (!v.contains("rua=")) {
                findings.add(finding("EMAIL_DMARC_RUA_MISSING", Severity.LOW, dmarcHost, Map.of("record", dmarc.get())));
            }
            // pct= defaults to 100 per RFC 7489 5.3 when absent - only a record that explicitly
            // sets it below 100 is a real gap (enforcement applies to just a sampled fraction of
            // mail), never its mere absence.
            Integer pct = parsePct(v);
            if (pct != null && pct < 100) {
                findings.add(finding(
                        "EMAIL_DMARC_PCT_BELOW_100", Severity.LOW, dmarcHost,
                        Map.of("record", dmarc.get(), "pct", pct)));
            }
            // sp= (RFC 7489 6.3) overrides p= specifically for subdomains - absent, it's not a
            // gap at all (p= already applies to subdomains too, per spec default). Only an
            // EXPLICIT sp= weaker than the domain's own p= is the real finding: someone
            // deliberately carved out a lower bar for every subdomain, which may be intentional
            // (subdomains known not to send mail) or a forgotten leftover from testing - either
            // way, worth a human look, the same framing DNS_DMARC_POLICY_NONE already uses for
            // p=none itself.
            Integer pStrength = dmarcPolicyStrength(tagValue(v, "p"));
            Integer spStrength = dmarcPolicyStrength(tagValue(v, "sp"));
            if (pStrength != null && spStrength != null && spStrength < pStrength) {
                findings.add(finding(
                        "DNS_DMARC_SUBDOMAIN_POLICY_WEAKER",
                        Severity.MEDIUM,
                        dmarcHost,
                        Map.of("record", dmarc.get())));
            }
        }

        // CAA and DNSSEC are read at a parent of a sub-domain target (the nearest CAA RRset, the
        // containing zone's apex - see DnsRecordFetcher/ZoneApexFinder). The finding stays keyed on
        // the target hostname as before: a sub-domain target's open finding that is still true
        // (nothing anywhere up the tree, an unsigned zone) keeps its key and first-seen date; the
        // evidence says which names were actually checked.
        if (coverage.isUnknown(DnsCheck.CAA)) {
            unevaluated.add("DNS_CAA_MISSING");
        } else if (!records.caaPresent()) {
            Map<String, Object> evidence = new LinkedHashMap<>(coverage.evidence(DnsCheck.CAA));
            if (records.caaNamesChecked().size() > 1) {
                evidence.put("namesChecked", records.caaNamesChecked());
            }
            findings.add(finding("DNS_CAA_MISSING", Severity.LOW, hostname, Map.copyOf(evidence)));
        }

        if (coverage.isUnknown(DnsCheck.DNSKEY)) {
            unevaluated.add("DNSSEC_NOT_ENABLED");
        } else if (!records.dnskeyPresent()) {
            // Presence-only: full DNSSEC chain validation (RRSIG/DS matching
            // up the delegation chain) is out of scope for Phase 1.
            Map<String, Object> evidence = new LinkedHashMap<>(coverage.evidence(DnsCheck.DNSKEY));
            if (records.zoneApex() != null && !records.zoneApex().equalsIgnoreCase(hostname)) {
                evidence.put("zone", records.zoneApex());
            }
            findings.add(finding("DNSSEC_NOT_ENABLED", Severity.MEDIUM, hostname, Map.copyOf(evidence)));
        }

        mtaStsFinding(hostname, records, coverage, unevaluated).ifPresent(findings::add);

        if (coverage.isUnknown(DnsCheck.TLS_RPT)) {
            unevaluated.add("EMAIL_TLS_RPT_MISSING");
        } else if (!records.tlsRptTxtPresent()) {
            findings.add(finding("EMAIL_TLS_RPT_MISSING", Severity.LOW, hostname, coverage.evidence(DnsCheck.TLS_RPT)));
        }

        if (coverage.isUnknown(DnsCheck.BIMI)) {
            unevaluated.add("EMAIL_BIMI_ABSENT");
        } else if (!records.bimiTxtPresent()) {
            // Positive/maturity signal, not a vulnerability - same framing as
            // EXPOSURE_SECURITY_TXT_PRESENT's absence-isn't-penalized stance,
            // except here the record itself would be the good news, so it's
            // the *absence* that's Info-level context, not a real gap.
            findings.add(finding("EMAIL_BIMI_ABSENT", Severity.INFO, hostname, coverage.evidence(DnsCheck.BIMI)));
        }

        if (records.dkimSelectorsFound().isEmpty() && coverage.isUnknown(DnsCheck.DKIM)) {
            unevaluated.add("DNS_DKIM_NOT_DETECTED");
        } else if (records.dkimSelectorsFound().isEmpty()) {
            // Best-effort only: a real DKIM setup using a selector name
            // outside the common-name probe list would produce a false
            // "not detected" here, same caveat every ASM tool has for this
            // check - kept at LOW severity to reflect that low confidence.
            findings.add(finding("DNS_DKIM_NOT_DETECTED", Severity.LOW, hostname, Map.of()));
        }
        findings.addAll(dkimWeakKeyFindings(hostname, records));
        if (coverage.isUnknown(DnsCheck.DKIM)) {
            // A selector whose lookup failed may be the one carrying a weak key with an open finding.
            unevaluated.add("DNS_DKIM_WEAK_KEY");
        }

        for (String danglingHost : records.danglingMxHosts()) {
            findings.add(finding(
                    "DNS_MX_TO_DANGLING_HOST",
                    Severity.HIGH,
                    danglingHost,
                    Map.of("mxHost", danglingHost)));
        }
        if (coverage.isUnknown(DnsCheck.MX) || coverage.isUnknown(DnsCheck.MX_TARGETS)) {
            unevaluated.add("DNS_MX_TO_DANGLING_HOST");
        }

        // The two SOA rules and the wildcard rule are positive findings, not absence checks, but
        // an UNKNOWN input still must not count as "checked, not present": that would resolve
        // their open findings on a blip, to be recreated next run.
        if (coverage.isUnknown(DnsCheck.SOA)) {
            unevaluated.add("DNS_SOA_SERIAL_STALE");
            unevaluated.add("DNS_SOA_RETRY_EXCEEDS_REFRESH");
        }
        if (coverage.isUnknown(DnsCheck.WILDCARD)) {
            unevaluated.add("SUBDOMAIN_WILDCARD_DNS");
        }

        // The SOA is the containing zone's (read at its apex): for a sub-domain target the
        // finding names the zone, which is what an operator has to edit. Same as before for an
        // apex target. These never fired for sub-domain targets before, so no existing key moves.
        String soaAsset = records.zoneApex() != null ? records.zoneApex() : hostname;
        if (records.soaSerial() != null) {
            LocalDate encoded = tryParseSoaSerialAsDate(records.soaSerial());
            if (encoded != null) {
                long yearsOld = ChronoUnit.YEARS.between(encoded, LocalDate.now(ZoneOffset.UTC));
                if (yearsOld >= 2) {
                    findings.add(finding(
                            "DNS_SOA_SERIAL_STALE",
                            Severity.LOW,
                            soaAsset,
                            Map.of("serial", records.soaSerial(), "encodedDate", encoded.toString())));
                }
            }
        }

        if (records.soaRefreshSeconds() != null && records.soaRetrySeconds() != null
                && records.soaRetrySeconds() >= records.soaRefreshSeconds()) {
            // RFC 1912 2.2: retry (how often a secondary re-attempts a FAILED refresh) should be
            // smaller than refresh (the normal successful re-check interval) - otherwise a
            // secondary that misses one refresh gets no extra chances before the next regularly
            // scheduled one anyway, defeating retry's purpose and letting a secondary silently
            // drift stale for longer than intended after a transient master outage.
            findings.add(finding(
                    "DNS_SOA_RETRY_EXCEEDS_REFRESH",
                    Severity.LOW,
                    soaAsset,
                    Map.of("refreshSeconds", records.soaRefreshSeconds(), "retrySeconds", records.soaRetrySeconds())));
        }

        if (records.wildcardDnsDetected()) {
            // Emitted from here (not SubdomainEnumModule) since it's a
            // single apex-level DNS probe with no per-subdomain fan-out
            // needed - but it's a subdomain-enumeration-confidence signal,
            // hence the SUBDOMAIN_HYGIENE category rather than DNS.
            findings.add(new RawFinding(
                    "SUBDOMAIN_WILDCARD_DNS",
                    Severity.INFO,
                    Category.SUBDOMAIN_HYGIENE,
                    "Wildcard DNS detected",
                    "This zone resolves arbitrary, non-existent subdomains, which means passive subdomain "
                            + "enumeration results for this target may include false positives and should be "
                            + "interpreted with that in mind.",
                    hostname,
                    Map.of()));
        }

        return new Evaluation(List.copyOf(findings), Collections.unmodifiableSet(unevaluated));
    }

    /**
     * Fires when either half of MTA-STS is definitively absent - the TXT record (from a resolver
     * that answered) or the policy (see MtaStsPolicyCheck for what counts). When neither is
     * definitively absent but one is UNKNOWN, the rule is unevaluated. Evidence says which half
     * was missing and, for the policy, why.
     */
    private static Optional<RawFinding> mtaStsFinding(
            String hostname, DnsRecords records, DnsLookupCoverage coverage, Set<String> unevaluated) {
        boolean txtUnknown = coverage.isUnknown(DnsCheck.MTA_STS_TXT);
        MtaStsPolicyCheck.Status policy;
        if (coverage.isUnknown(DnsCheck.MTA_STS_POLICY)) {
            policy = MtaStsPolicyCheck.Status.UNKNOWN;
        } else if (records.mtaStsPolicy() != null) {
            policy = records.mtaStsPolicy().status();
        } else {
            policy = records.mtaStsPolicyFilePresent() ? MtaStsPolicyCheck.Status.VALID : MtaStsPolicyCheck.Status.ABSENT;
        }
        boolean txtAbsent = !txtUnknown && !records.mtaStsTxtPresent();
        boolean policyAbsent = policy == MtaStsPolicyCheck.Status.ABSENT;
        if (!txtAbsent && !policyAbsent) {
            if (txtUnknown || policy == MtaStsPolicyCheck.Status.UNKNOWN) {
                unevaluated.add("EMAIL_MTA_STS_MISSING");
            }
            return Optional.empty();
        }
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("txtPresent", txtUnknown ? "unknown" : records.mtaStsTxtPresent());
        evidence.put(
                "policyFilePresent",
                policy == MtaStsPolicyCheck.Status.UNKNOWN ? "unknown" : policy == MtaStsPolicyCheck.Status.VALID);
        if (records.mtaStsPolicy() != null) {
            evidence.put("policyResult", records.mtaStsPolicy().reason());
        }
        return Optional.of(finding("EMAIL_MTA_STS_MISSING", Severity.MEDIUM, hostname, Map.copyOf(evidence)));
    }

    private static Optional<String> firstDmarcRecord(List<String> txt) {
        return txt.stream().filter(t -> t.toLowerCase().startsWith("v=dmarc1")).findFirst();
    }

    /**
     * A sub-domain target with no {@code _dmarc} record of its own: RFC 7489 6.6.3 has receivers
     * apply the organizational domain's record, with its {@code sp=} tag (or {@code p=} when sp is
     * absent - 6.3) as the policy for this name. This used to be a HIGH DNS_DMARC_MISSING on any
     * sub-domain target, however strict the org's policy.
     *
     * <ul>
     *   <li>Org lookup failed: every DMARC rule is unevaluated (we cannot tell "inherits a policy"
     *       from "has none").
     *   <li>No record at either name: DNS_DMARC_MISSING, keyed on {@code _dmarc.<target>} exactly as
     *       before (an existing open finding keeps its key), evidence showing both lookups.
     *   <li>Inherited record: judged as the policy this name actually gets. DNS_DMARC_POLICY_NONE
     *       when the effective subdomain policy (sp, else p) is none; EMAIL_DMARC_RUA_MISSING and
     *       EMAIL_DMARC_PCT_BELOW_100 as for an own record, since rua/pct govern this name's mail
     *       too. DNS_DMARC_SUBDOMAIN_POLICY_WEAKER is not raised here: it describes the org record's
     *       own sp-vs-p carve-out (reported against the org domain when that is a target), and for
     *       this name the carve-out simply <em>is</em> its policy - the weak case is already
     *       DNS_DMARC_POLICY_NONE, and quarantine still enforces. These findings use the asset
     *       {@code _dmarc.<org domain>} - the record someone has to edit - and say in evidence which
     *       target inherited it and which tag applied.
     * </ul>
     */
    private static void inheritedDmarcFindings(
            String hostname, DnsRecords records, DnsLookupCoverage coverage, List<RawFinding> findings,
            Set<String> unevaluated) {
        if (coverage.isUnknown(DnsCheck.DMARC_ORG)) {
            unevaluated.addAll(DMARC_RULES);
            return;
        }
        String orgDmarcHost = "_dmarc." + records.dmarcOrgDomain();
        Optional<String> orgRecord = firstDmarcRecord(records.orgDmarcTxtRecords());
        if (orgRecord.isEmpty()) {
            Map<String, Object> evidence = new LinkedHashMap<>(coverage.evidence(DnsCheck.DMARC));
            evidence.put("organizationalDomain", records.dmarcOrgDomain());
            evidence.put("organizationalDomainLookup", coverage.evidence(DnsCheck.DMARC_ORG));
            findings.add(finding("DNS_DMARC_MISSING", Severity.HIGH, "_dmarc." + hostname, Map.copyOf(evidence)));
            return;
        }
        String record = orgRecord.get();
        String v = record.toLowerCase();
        String sp = tagValue(v, "sp");
        boolean spApplies = dmarcPolicyStrength(sp) != null;
        String effective = spApplies ? sp : tagValue(v, "p");
        Map<String, Object> base = new LinkedHashMap<>();
        base.put("record", record);
        base.put("policySource", orgDmarcHost);
        base.put("inheritedBy", hostname);
        if ("none".equals(effective)) {
            Map<String, Object> evidence = new LinkedHashMap<>(base);
            evidence.put("appliedTag", spApplies ? "sp" : "p");
            evidence.put("effectivePolicy", effective);
            findings.add(finding("DNS_DMARC_POLICY_NONE", Severity.MEDIUM, orgDmarcHost, Map.copyOf(evidence)));
        }
        if (!v.contains("rua=")) {
            findings.add(finding("EMAIL_DMARC_RUA_MISSING", Severity.LOW, orgDmarcHost, Map.copyOf(base)));
        }
        Integer pct = parsePct(v);
        if (pct != null && pct < 100) {
            Map<String, Object> evidence = new LinkedHashMap<>(base);
            evidence.put("pct", pct);
            findings.add(finding("EMAIL_DMARC_PCT_BELOW_100", Severity.LOW, orgDmarcHost, Map.copyOf(evidence)));
        }
    }

    private static boolean hasAllOrRedirectMechanism(String spfRecordLowercase) {
        for (String token : spfRecordLowercase.split("\\s+")) {
            String mechanism = token.startsWith("+") || token.startsWith("-") || token.startsWith("~")
                    || token.startsWith("?") ? token.substring(1) : token;
            if (mechanism.equals("all") || token.startsWith("redirect=")) {
                return true;
            }
        }
        return false;
    }

    private static final Pattern PCT_PATTERN = Pattern.compile("pct=(\\d{1,3})");

    private static Integer parsePct(String dmarcRecordLowercase) {
        Matcher m = PCT_PATTERN.matcher(dmarcRecordLowercase);
        return m.find() ? Integer.parseInt(m.group(1)) : null;
    }

    /**
     * Exact tag-name match on a ";"-split record, not a regex on the raw string - "p=" as a
     * substring also matches inside "sp=", which would make a naive {@code contains("p=")} or a
     * loosely-anchored regex misread sp='s own value as p='s (or vice versa). Mirrors
     * HttpHeaderParser#cookieDomainAttribute's own same-shaped tag-value extraction.
     */
    private static String tagValue(String recordLowercase, String tagName) {
        for (String part : recordLowercase.split(";")) {
            String trimmed = part.trim();
            int eq = trimmed.indexOf('=');
            if (eq > 0 && trimmed.substring(0, eq).trim().equals(tagName)) {
                return trimmed.substring(eq + 1).trim();
            }
        }
        return null;
    }

    /** RFC 7489 11.2's own three policy values, ranked by strength - null for a missing tag or an unrecognized value (never guessed at). */
    private static Integer dmarcPolicyStrength(String policy) {
        if (policy == null) {
            return null;
        }
        return switch (policy) {
            case "reject" -> 2;
            case "quarantine" -> 1;
            case "none" -> 0;
            default -> null;
        };
    }

    /**
     * Interprets a SOA serial under the near-universal YYYYMMDDnn convention (the two trailing
     * digits are a same-day revision counter) - not every zone actually follows it (a plain
     * incrementing integer is equally valid per RFC 1035), so this only returns a date when the
     * serial is exactly 10 digits AND those digits form a real calendar date within a sane range
     * (1990 through the current year) - anything else (a 5-digit incrementing counter, a
     * randomly-seeded value, a future-dated typo) is "can't tell", not "must be very old",
     * matching this file's own DNS_DKIM_NOT_DETECTED precedent for a best-effort, low-confidence
     * signal: LOW severity, and silence rather than a guess when the convention doesn't hold.
     */
    static LocalDate tryParseSoaSerialAsDate(long serial) {
        if (serial < 1_000_000_000L || serial > 9_999_999_999L) {
            return null;
        }
        String digits = Long.toString(serial);
        try {
            int year = Integer.parseInt(digits.substring(0, 4));
            int month = Integer.parseInt(digits.substring(4, 6));
            int day = Integer.parseInt(digits.substring(6, 8));
            if (year < 1990 || year > LocalDate.now(ZoneOffset.UTC).getYear()) {
                return null;
            }
            return LocalDate.of(year, month, day);
        } catch (Exception e) {
            return null;
        }
    }

    /** Threshold per current DKIM best-practice guidance (M3AAWG, dkim.org) - RSA keys below this are considered crackable with realistic resources, the same line NIST drew for RSA generally back in 2013. */
    private static final int MIN_DKIM_RSA_KEY_BITS = 2048;

    /**
     * Only evaluates selectors this module's own best-effort probe already found (see
     * DNS_DKIM_NOT_DETECTED above) - a selector using an uncommon name is invisible to this check
     * for the exact same reason. Each selector is judged independently: a domain can have one
     * strong and one weak key live at once (e.g. mid-rotation).
     */
    static List<RawFinding> dkimWeakKeyFindings(String hostname, DnsRecords records) {
        List<RawFinding> findings = new ArrayList<>();
        List<String> selectors = records.dkimSelectorsFound();
        List<String> rawTxt = records.dkimRawTxtFound();
        for (int i = 0; i < selectors.size() && i < rawTxt.size(); i++) {
            String selector = selectors.get(i);
            DkimKeyAnalyzer.rsaKeyBitLength(rawTxt.get(i)).filter(bits -> bits < MIN_DKIM_RSA_KEY_BITS).ifPresent(bits -> {
                String asset = selector + "._domainkey." + hostname;
                findings.add(finding(
                        "DNS_DKIM_WEAK_KEY", Severity.MEDIUM, asset, Map.of("selector", selector, "keyBits", bits)));
            });
        }
        return findings;
    }

    private static RawFinding finding(String ruleId, Severity severity, String asset, Map<String, Object> evidence) {
        String[] copy = COPY.get(ruleId);
        return new RawFinding(ruleId, severity, Category.DNS, copy[0], copy[1], asset, evidence);
    }

    private static final Map<String, String[]> COPY = Map.ofEntries(
            Map.entry(
                    "DNS_SPF_MISSING",
                    new String[] {
                        "Missing SPF record",
                        "No Sender Policy Framework record was found, allowing any server to send email appearing to originate from this domain."
                    }),
            Map.entry(
                    "DNS_SPF_TOO_PERMISSIVE",
                    new String[] {
                        "Overly permissive SPF record",
                        "The SPF record ends in +all or ?all, which allows any server (or fails open) to send mail as this domain."
                    }),
            Map.entry(
                    "DNS_SPF_MISSING_ALL_MECHANISM",
                    new String[] {
                        "SPF record has no terminating all mechanism",
                        "This SPF record has no all mechanism (and no redirect= taking its place), so RFC 7208 "
                                + "evaluates any sender IP matching none of the earlier mechanisms as Neutral - the "
                                + "same practical effect as an explicit ?all, just reached by omission rather than "
                                + "intent. Mail from an unauthorized server gets no SPF signal against it at all."
                    }),
            Map.entry(
                    "DNS_DMARC_MISSING",
                    new String[] {
                        "Missing DMARC record",
                        "No DMARC record was found at _dmarc.<domain>, so spoofed mail claiming to be from this domain is not policed."
                    }),
            Map.entry(
                    "DNS_DMARC_POLICY_NONE",
                    new String[] {
                        "DMARC policy set to none",
                        "A DMARC record exists but its policy is p=none, meaning failing messages are only monitored, not rejected or quarantined."
                    }),
            Map.entry(
                    "DNS_DMARC_SUBDOMAIN_POLICY_WEAKER",
                    new String[] {
                        "DMARC subdomain policy weaker than the domain's own policy",
                        "This DMARC record's sp= (subdomain policy) tag is explicitly set weaker than its own p= "
                                + "policy (e.g. p=reject but sp=none), carving out a lower enforcement bar for every "
                                + "subdomain. Spoofed mail appearing to come from any subdomain gets less protection "
                                + "than mail from the apex domain itself."
                    }),
            Map.entry(
                    "DNS_CAA_MISSING",
                    new String[] {
                        "Missing CAA record",
                        "No CAA record restricts which Certificate Authorities may issue certificates for this domain."
                    }),
            Map.entry(
                    "DNSSEC_NOT_ENABLED",
                    new String[] {
                        "DNSSEC not enabled",
                        "No DNSKEY records were found for this zone, indicating the zone is not signed with DNSSEC."
                    }),
            Map.entry(
                    "EMAIL_MTA_STS_MISSING",
                    new String[] {
                        "MTA-STS not fully enforced",
                        "Either the _mta-sts DNS TXT record or the https://mta-sts.<domain>/.well-known/mta-sts.txt "
                                + "policy file is missing, so inbound mail servers have no way to enforce TLS when "
                                + "delivering mail to this domain."
                    }),
            Map.entry(
                    "EMAIL_TLS_RPT_MISSING",
                    new String[] {
                        "TLS-RPT not configured",
                        "No _smtp._tls TXT record was found, so this domain receives no reports when other mail "
                                + "servers fail to negotiate TLS while delivering mail to it."
                    }),
            Map.entry(
                    "EMAIL_BIMI_ABSENT",
                    new String[] {
                        "No BIMI record published",
                        "No default._bimi TXT record was found. BIMI lets supporting mail clients display a "
                                + "verified brand logo next to authenticated mail from this domain - its absence is "
                                + "a maturity signal, not a vulnerability."
                    }),
            Map.entry(
                    "EMAIL_DMARC_RUA_MISSING",
                    new String[] {
                        "DMARC record has no aggregate report address",
                        "A DMARC record exists but has no rua= tag, so nobody receives aggregate reports of "
                                + "authentication failures - even a strict p=reject policy is running with no "
                                + "visibility into what's actually being blocked or who's sending unauthenticated "
                                + "mail as this domain."
                    }),
            Map.entry(
                    "DNS_MX_TO_DANGLING_HOST",
                    new String[] {
                        "MX record points to a non-resolving host",
                        "This domain's MX record points to a mail server hostname that no longer resolves (no A "
                                + "or AAAA record) - the same takeover shape as a dangling CNAME, applied to mail "
                                + "routing: anyone able to register or re-point that abandoned hostname could "
                                + "intercept mail addressed to this domain."
                    }),
            Map.entry(
                    "DNS_SPF_MULTIPLE_RECORDS",
                    new String[] {
                        "Multiple SPF records published",
                        "More than one SPF-type TXT record was found at this domain's apex. Per RFC 7208, this "
                                + "makes SPF evaluation return PermError regardless of what either record says - "
                                + "mail servers checking SPF for this domain get a hard failure, not the weaker of "
                                + "the two policies."
                    }),
            Map.entry(
                    "DNS_SPF_LOOKUP_LIMIT_EXCEEDED",
                    new String[] {
                        "SPF record exceeds the 10-lookup limit",
                        "This domain's SPF record requires more than 10 DNS \"lookup\" mechanisms "
                                + "(include/a/mx/ptr/exists/redirect) once every nested include is followed - RFC "
                                + "7208 mandates a hard PermError past this limit, meaning most mail servers "
                                + "checking SPF for this domain treat it as if SPF were entirely broken, "
                                + "regardless of how carefully the policy itself was written."
                    }),
            Map.entry(
                    "DNS_SPF_INCLUDE_DANGLING",
                    new String[] {
                        "SPF record includes a domain with no SPF record of its own",
                        "This domain's SPF record references another domain via include: that has no SPF TXT "
                                + "record of its own - the same takeover shape as a dangling CNAME or MX, applied to "
                                + "SPF: whoever can register or reconfigure that referenced domain could add "
                                + "themselves as an authorized sender for this domain's mail."
                    }),
            Map.entry(
                    "EMAIL_DMARC_PCT_BELOW_100",
                    new String[] {
                        "DMARC policy applies to only a fraction of mail",
                        "The DMARC record's pct= value is below 100, so its policy (quarantine/reject) is only "
                                + "enforced for a sampled percentage of messages that fail authentication - the rest "
                                + "are treated as if the policy were p=none, regardless of how strict the policy "
                                + "itself looks."
                    }),
            Map.entry(
                    "DNS_SOA_SERIAL_STALE",
                    new String[] {
                        "SOA serial suggests an unmaintained zone",
                        "This zone's SOA serial number, read under the common YYYYMMDDnn convention, encodes a "
                                + "date more than 2 years in the past - a signal (not proof, since not every zone "
                                + "uses this convention) that the zone's DNS records haven't been updated in a long "
                                + "time and may reflect abandoned or unmaintained infrastructure."
                    }),
            Map.entry(
                    "DNS_SOA_RETRY_EXCEEDS_REFRESH",
                    new String[] {
                        "SOA retry interval is not shorter than the refresh interval",
                        "RFC 1912 2.2 says the SOA retry value (how often a secondary nameserver re-attempts a "
                                + "failed zone refresh) should be smaller than the refresh value (the normal "
                                + "successful re-check interval). Here retry is equal to or larger than refresh, so "
                                + "a secondary that misses one refresh gets no extra chances before the next "
                                + "regularly scheduled one anyway - a secondary can drift stale for longer than "
                                + "intended after a transient outage on the primary nameserver."
                    }),
            Map.entry(
                    "DNS_DKIM_NOT_DETECTED",
                    new String[] {
                        "No DKIM record found at common selector names",
                        "No DKIM TXT record was found at any commonly-used selector name (default, google, "
                                + "selector1, selector2, k1, dkim). DKIM selector names are arbitrary, so this is a "
                                + "best-effort check - a real DKIM setup using an uncommon selector would not be "
                                + "detected by this probe."
                    }),
            Map.entry(
                    "DNS_SPF_PTR_MECHANISM_DEPRECATED",
                    new String[] {
                        "SPF record uses the deprecated ptr mechanism",
                        "This domain's SPF record uses the ptr (or ptr:domain) mechanism, which RFC 7208 5.5 "
                                + "explicitly says SHOULD NOT be used: it requires a slow reverse-then-forward DNS "
                                + "lookup per sender IP, is unreliable, and some mail validators skip evaluating it "
                                + "entirely or treat its mere presence as an automatic SPF failure."
                    }),
            Map.entry(
                    "DNS_DKIM_WEAK_KEY",
                    new String[] {
                        "DKIM record uses a weak RSA key",
                        "A DKIM TXT record was found with an RSA public key below 2048 bits - the current minimum "
                                + "recommended by DKIM deployment guidance (M3AAWG, dkim.org), matching the same line "
                                + "NIST drew for RSA generally in 2013. A key this size is within reach of realistic "
                                + "factoring resources, letting an attacker forge DKIM-valid mail from this domain."
                    }));
}
