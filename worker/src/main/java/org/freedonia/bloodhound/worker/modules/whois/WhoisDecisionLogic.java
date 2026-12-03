package org.freedonia.bloodhound.worker.modules.whois;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.freedonia.bloodhound.common.net.RegistrableDomains;
import org.freedonia.bloodhound.common.findings.Category;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.findings.Severity;

/**
 * Pure interpretation of a WhoisFields lookup into findings - no network
 * calls. Only WHOIS_EXPIRY_APPROACHING is decided here: WHOIS_REGISTRANT_CHANGED
 * needs this target's history, which only central-server's WhoisIngestionService
 * can see (this module is stateless, matching the SubdomainEnumModule pattern).
 */
public final class WhoisDecisionLogic {

    private static final long EXPIRING_SOON_DAYS = 30;

    private WhoisDecisionLogic() {}

    /**
     * The name WHOIS/RDAP is actually asked about for a target: its ICANN registrable domain. A
     * registry holds registrations, not sub-domains - querying {@code app.example.com} came back
     * empty (no WHOIS_* rule could ever fire for a sub-domain target), and the old last-label TLD
     * split was right for {@code example.co.uk}'s server but still asked about the whole name.
     *
     * <p>Empty - skip the lookup - when the target sits under a PRIVATE-section suffix
     * ({@code foo.github.io}): the registration that exists there is the platform operator's
     * ({@code github.io}), and its expiry, lock state or registrar changes are not the customer's
     * to act on; reporting them against the customer's target would be noise. Also empty for a
     * target that is itself a public suffix or an IP literal, which has no registration at all.
     */
    public static Optional<String> lookupDomain(String targetHostname) {
        if (RegistrableDomains.isUnderPrivateSuffix(targetHostname)) {
            return Optional.empty();
        }
        return RegistrableDomains.registrableDomain(targetHostname);
    }

    public static List<RawFinding> decide(String hostname, WhoisFields fields, Instant now) {
        List<RawFinding> findings = new java.util.ArrayList<>();

        if (fields.expiryDate() != null && fields.expiryDate().isBefore(now.plus(EXPIRING_SOON_DAYS, ChronoUnit.DAYS))) {
            findings.add(new RawFinding(
                    "WHOIS_EXPIRY_APPROACHING",
                    Severity.HIGH,
                    Category.WHOIS,
                    "Domain registration expiring soon",
                    "This domain's registration expires within 30 days.",
                    hostname,
                    Map.of("expiryDate", fields.expiryDate().toString())));
        }

        // Only judged when statusCodes actually came back non-empty - a registry this app
        // couldn't get status data from at all (RDAP omits it, or the raw-text fallback's
        // "Domain Status:" line format didn't match) means "unknown", not "unlocked". Matches
        // this module's own DNS-sibling's best-effort-signal precedent (DNS_DKIM_NOT_DETECTED):
        // silence over a guess when the data just isn't there.
        //
        // Spaces stripped before matching: RDAP's own EPP status vocabulary is spaced lowercase
        // ("client transfer prohibited"), while ICANN-2013-RAA raw-WHOIS text uses concatenated
        // camelCase ("clientTransferProhibited") - lowercasing then stripping spaces normalizes
        // both fetch paths' shapes to the same comparable form.
        if (!fields.statusCodes().isEmpty()
                && fields.statusCodes().stream().noneMatch(s -> normalizeStatus(s).contains("transferprohibited"))) {
            findings.add(new RawFinding(
                    "WHOIS_NO_TRANSFER_LOCK",
                    Severity.MEDIUM,
                    Category.WHOIS,
                    "Domain has no transfer lock",
                    "This domain's WHOIS/RDAP status shows no clientTransferProhibited (or equivalent registry) "
                            + "lock, making it easier for an attacker with access to the registrant account or "
                            + "registrar to initiate an unauthorized transfer away from the current registrar.",
                    hostname,
                    Map.of("statusCodes", fields.statusCodes())));
        }

        // pendingDelete/redemptionPeriod are the two EPP statuses ICANN's own deletion lifecycle
        // (expired -> auto-renew grace -> redemptionPeriod -> pendingDelete -> released) assigns
        // once a registration has ALREADY lapsed - a much more urgent, already-happening signal
        // than WHOIS_EXPIRY_APPROACHING's "will expire within 30 days" forecast. Once released,
        // anyone can register the domain and inherit whatever trust, inbound mail, or traffic is
        // still pointed at it - the exact same hijack shape SUBDOMAIN_DANGLING_CNAME covers for a
        // deleted cloud resource, but for the apex registration itself.
        if (fields.statusCodes().stream()
                .anyMatch(s -> {
                    String n = normalizeStatus(s);
                    return n.contains("pendingdelete") || n.contains("redemptionperiod");
                })) {
            findings.add(new RawFinding(
                    "WHOIS_DOMAIN_PENDING_DELETE",
                    Severity.CRITICAL,
                    Category.WHOIS,
                    "Domain registration has lapsed and is pending deletion",
                    "This domain's WHOIS/RDAP status shows pendingDelete or redemptionPeriod, meaning the "
                            + "registration has already expired and the domain is in ICANN's deletion pipeline. "
                            + "Once released it can be registered by anyone, who could then hijack residual trust, "
                            + "inbound email, or traffic still pointed at this domain.",
                    hostname,
                    Map.of("statusCodes", fields.statusCodes())));
        }

        return findings;
    }

    private static String normalizeStatus(String status) {
        return status.toLowerCase(java.util.Locale.ROOT).replace(" ", "");
    }
}
