package org.freedonia.bloodhound.worker.modules.zap;

import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.freedonia.bloodhound.common.findings.Category;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.findings.Severity;
import org.freedonia.bloodhound.worker.modules.ThirdPartyEvidence;
import org.freedonia.bloodhound.worker.modules.common.NativeRuleDuplicates;

/**
 * Pure interpretation of ZAP alerts into findings - no network/JSON work
 * here, see {@link ZapScanRunner}/{@link ZapAlertParser}.
 *
 * <p>ruleId is "ZAP_ALERT_" + pluginId rather than a hand-curated rule_id
 * (unlike every other Tier 1/Tier 2 module) since ZAP's plugin set is large
 * (100+ active-scan rules) and already carries its own stable identifier,
 * title, description and remediation text per alert - there's nothing to add
 * by hand-writing rules_catalog copy for each one, and no rules_catalog seed
 * rows are needed for this module: findings are fully self-describing (see
 * RawFinding's title/description fields). Category WEB_APP does carry a
 * ScoringEngine weight (0.15), so every duplicate or per-URL repeat emitted
 * here costs score - which is why native duplicates are dropped and site-wide
 * alerts are folded to one finding per host (see {@link #map}).
 *
 * <p>Asset shapes: the alert URL (default), the hostname (site-wide header
 * alerts), or "host: cookieName" (cookie alerts) - see {@link ZapAlertGrouping}.
 * Reconciliation is per job host via scan_scope, which all three shapes share.
 */
public final class ZapAlertMapper {

    /** How many affected URLs a per-host finding lists; {@code urlCount} carries the full number. */
    static final int MAX_URLS_IN_EVIDENCE = 10;

    /**
     * ZAP passive rules whose evidence is personal data: 10062 "PII Disclosure" (a card number in
     * a response), 10024 "Information Disclosure - Sensitive Information in URL" and 10025 "...
     * in HTTP Referrer Header" (the value of a parameter named like a credential or holding an
     * email address, card number or SSN). Their evidence is never stored; see {@link #toFinding}.
     */
    static final Set<String> PERSONAL_DATA_PLUGIN_IDS = Set.of("10024", "10025", "10062");

    private ZapAlertMapper() {}

    /**
     * Pipeline, in order: drop noise plugins and "False Positive"-confidence alerts; drop alerts a
     * native rule already reports ({@link NativeRuleDuplicates}); group what is left by plugin and
     * asset ({@link ZapAlertGrouping} decides whether the asset is the URL, the host, or the
     * host's cookie); emit one finding per group.
     */
    public static List<RawFinding> map(List<ZapAlert> alerts) {
        List<ZapAlert> kept = new ArrayList<>();
        for (ZapAlert alert : alerts) {
            if (!ZapNoiseRules.IGNORED_PLUGIN_IDS.contains(alert.pluginId())
                    && confidenceRank(alert.confidence()) > FALSE_POSITIVE) {
                kept.add(alert);
            }
        }
        kept = withoutNativeDuplicates(kept);

        Map<String, List<ZapAlert>> groups = new LinkedHashMap<>();
        for (ZapAlert alert : kept) {
            groups.computeIfAbsent(alert.pluginId() + "|" + assetFor(alert), k -> new ArrayList<>()).add(alert);
        }
        List<RawFinding> findings = new ArrayList<>();
        for (List<ZapAlert> group : groups.values()) {
            findings.add(toFinding(group));
        }
        return findings;
    }

    /**
     * A ROOT_URL_ONLY entry (cookies) is dropped only for a cookie ZAP also saw set on the host's
     * root URL - the response the native cookie rules judge - and then for every URL that cookie
     * was seen on, since it is the same cookie.
     */
    private static List<ZapAlert> withoutNativeDuplicates(List<ZapAlert> alerts) {
        Set<String> cookiesSetAtRoot = new HashSet<>();
        for (ZapAlert alert : alerts) {
            NativeRuleDuplicates.forZapAlert(alert.alertRef(), alert.pluginId())
                    .filter(e -> e.scope() == NativeRuleDuplicates.Scope.ROOT_URL_ONLY)
                    .filter(e -> isRootUrl(alert.url()))
                    .ifPresent(e -> cookiesSetAtRoot.add(cookieKey(alert)));
        }
        List<ZapAlert> result = new ArrayList<>();
        for (ZapAlert alert : alerts) {
            boolean duplicate = NativeRuleDuplicates.forZapAlert(alert.alertRef(), alert.pluginId())
                    .map(e -> e.scope() == NativeRuleDuplicates.Scope.ANY_URL || cookiesSetAtRoot.contains(cookieKey(alert)))
                    .orElse(false);
            if (!duplicate) {
                result.add(alert);
            }
        }
        return result;
    }

    private static String cookieKey(ZapAlert alert) {
        return alert.pluginId() + "|" + alert.alertRef() + "|" + hostOf(alert.url()) + "|" + alert.param();
    }

    /**
     * The finding's affected_asset. A per-host asset falls back to the URL when the URL has no
     * parseable host, so a malformed alert is still reported rather than merged under "".
     */
    static String assetFor(ZapAlert alert) {
        String url = alert.url() == null ? "" : alert.url();
        ZapAlertGrouping.Mode mode = ZapAlertGrouping.modeFor(alert.pluginId());
        String host = mode == ZapAlertGrouping.Mode.PER_URL ? null : hostOf(url);
        if (host == null) {
            return url;
        }
        // The length cap keeps the asset inside FindingPayload's 500-char bound; a "cookie name"
        // that long is not one, and the per-host asset is the safe fallback.
        if (mode == ZapAlertGrouping.Mode.PER_COOKIE && alert.param() != null && !alert.param().isBlank()
                && alert.param().trim().length() <= 200) {
            return host + ": " + alert.param().trim();
        }
        return host;
    }

    /**
     * Lower-cased URI host. V129 derives the same string in SQL for existing rows
     * ({@code lower(substring(url from '^https?://([^/:?#]+)'))}); keep the two in step.
     */
    static String hostOf(String url) {
        if (url == null || url.isBlank()) {
            return null;
        }
        try {
            String host = URI.create(url.trim().replace(" ", "%20")).getHost();
            return host == null || host.isBlank() ? null : host.toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    static boolean isRootUrl(String url) {
        if (url == null) {
            return false;
        }
        try {
            URI uri = URI.create(url.trim().replace(" ", "%20"));
            String path = uri.getRawPath();
            return uri.getHost() != null && (path == null || path.isEmpty() || path.equals("/")) && uri.getRawQuery() == null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static RawFinding toFinding(List<ZapAlert> group) {
        // Representative: the most severe alert (after the confidence adjustment), then the most
        // confident, then the first URL in sorted order - so a re-run producing the same alerts
        // in a different order produces the same finding.
        ZapAlert rep = group.stream()
                .min(Comparator.comparing(ZapAlertMapper::effectiveSeverity)
                        .thenComparing(a -> -confidenceRank(a.confidence()))
                        .thenComparing(a -> a.url() == null ? "" : a.url()))
                .orElseThrow();
        Severity severity = effectiveSeverity(rep);

        Map<String, Object> evidence = new LinkedHashMap<>();
        putIfPresent(evidence, "solution", rep.solution());
        putIfPresent(evidence, "reference", rep.reference());
        // param and evidence are shown as ZAP captured them - evidence is the matched substring
        // (the Server header value for 10036, the reflected payload for an XSS), which is the
        // finding. ThirdPartyEvidence cleans the text (the scanned server chose it), masks
        // recognised credentials and card numbers in place, and caps the length. For ZAP's PII
        // alerts the evidence is the personal data itself, so it is replaced outright; param
        // stays, since for those alerts it names the parameter ("email", "password"), not a value.
        putIfPresent(evidence, "param", ThirdPartyEvidence.text(rep.param(), ThirdPartyEvidence.MAX_PARAM_CHARS));
        putIfPresent(
                evidence,
                "evidence",
                PERSONAL_DATA_PLUGIN_IDS.contains(rep.pluginId())
                        ? ThirdPartyEvidence.personalData(rep.evidence())
                        : ThirdPartyEvidence.text(rep.evidence(), ThirdPartyEvidence.MAX_EVIDENCE_CHARS));
        putIfPresent(evidence, "confidence", rep.confidence());
        Severity zapSeverity = severityFor(rep.risk());
        if (zapSeverity != severity) {
            evidence.put("lowConfidenceSeverityLoweredFrom", zapSeverity.name());
        }
        putIfPresent(evidence, "other", rep.other());
        if (ZapAlertGrouping.modeFor(rep.pluginId()) != ZapAlertGrouping.Mode.PER_URL) {
            List<String> urls = group.stream()
                    .map(ZapAlert::url)
                    .filter(u -> u != null && !u.isBlank())
                    .distinct()
                    .sorted()
                    .toList();
            evidence.put("urls", urls.subList(0, Math.min(urls.size(), MAX_URLS_IN_EVIDENCE)));
            evidence.put("urlCount", urls.size());
            // One plugin can raise several kinds of alert (10055: wildcard directive,
            // unsafe-inline, ...); the finding is titled after the most severe, the rest named here.
            List<String> names = group.stream()
                    .map(ZapAlert::name)
                    .filter(n -> n != null && !n.isBlank())
                    .distinct()
                    .sorted()
                    .toList();
            if (names.size() > 1) {
                evidence.put("alerts", names);
            }
        }

        return new RawFinding(
                "ZAP_ALERT_" + rep.pluginId(),
                severity,
                Category.WEB_APP,
                rep.name() == null ? "ZAP alert (plugin " + rep.pluginId() + ")" : rep.name(),
                describe(rep),
                assetFor(rep),
                evidence);
    }

    private static final int FALSE_POSITIVE = 0;
    private static final int LOW = 1;
    private static final int UNSTATED = 2;

    /**
     * ZAP's confidence levels, ranked. "False Positive" is ZAP saying the alert is wrong (set by
     * an alert filter or a user) and is dropped. Anything unrecognised ranks as Medium, i.e. is
     * taken at face value, as before.
     */
    static int confidenceRank(String confidence) {
        if (confidence == null) {
            return UNSTATED;
        }
        return switch (confidence.trim().toLowerCase(Locale.ROOT)) {
            case "false positive" -> FALSE_POSITIVE;
            case "low" -> LOW;
            case "high" -> 3;
            case "confirmed" -> 4;
            default -> UNSTATED;
        };
    }

    /**
     * Low confidence is ZAP's own "probably, but this check is guess-prone" - kept, since a
     * low-confidence active result (a timing-based injection, say) can still be real and is
     * worth a look, but one severity step down so these alerts don't weigh in WEB_APP scoring as
     * much as ZAP's confident ones. The ZAP risk is preserved in evidence.
     */
    static Severity effectiveSeverity(ZapAlert alert) {
        Severity severity = severityFor(alert.risk());
        if (confidenceRank(alert.confidence()) != LOW) {
            return severity;
        }
        return switch (severity) {
            case CRITICAL -> Severity.HIGH;
            case HIGH -> Severity.MEDIUM;
            case MEDIUM -> Severity.LOW;
            case LOW, INFO -> Severity.INFO;
        };
    }

    /**
     * description() alone is the exact same static blurb for every instance of a given plugin
     * (e.g. plugin 10003's "The identified library appears to be vulnerable.", regardless of
     * which library or CVE it actually is) - a security/product review found this made the
     * Vulnerable JS Library finding specifically useless on its own: no library name, no detected
     * version, no CVE, nothing an analyst could act on without re-running the scan by hand.
     * {@code other()} is where ZAP (via the retire.js add-on, for this plugin specifically) puts
     * that per-finding detail - appended here, not substituted, so the generic explanation of
     * *why this class of thing matters* survives alongside the specific *what was actually found*.
     */
    private static String describe(ZapAlert alert) {
        String description = alert.description() == null ? "" : alert.description();
        if (alert.other() == null || alert.other().isBlank()) {
            return description;
        }
        return description.isBlank() ? alert.other() : description + "\n\n" + alert.other();
    }

    static Severity severityFor(String zapRisk) {
        if (zapRisk == null) {
            return Severity.INFO;
        }
        return switch (zapRisk.trim().toLowerCase(Locale.ROOT)) {
            case "high" -> Severity.HIGH;
            case "medium" -> Severity.MEDIUM;
            case "low" -> Severity.LOW;
            default -> Severity.INFO; // "Informational" and anything unrecognized
        };
    }

    private static void putIfPresent(Map<String, Object> map, String key, String value) {
        if (value != null && !value.isBlank()) {
            map.put(key, value);
        }
    }
}
