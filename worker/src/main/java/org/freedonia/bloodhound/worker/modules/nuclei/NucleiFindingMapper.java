package org.freedonia.bloodhound.worker.modules.nuclei;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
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
 * Pure interpretation of parsed nuclei results into findings - no
 * process/JSON work here, see {@link NucleiFetcher}/{@link
 * NucleiResultParser}.
 *
 * <p>ruleId is {@code "NUCLEI_" + templateId} rather than a hand-curated
 * rule_id - same reasoning as {@code ZapAlertMapper}'s {@code ZAP_ALERT_}
 * scheme: nuclei's template set is large (10,000+) and each already carries
 * its own stable identifier, name, description, and (usually) a reference
 * URL, so there's nothing to add by hand-writing rules_catalog copy per
 * template, so no rules_catalog seed rows are needed. Category WEB_APP, as
 * for ZAP, which ScoringEngine weights - duplicates of native rules cost
 * score, hence {@link NativeRuleDuplicates}.
 */
public final class NucleiFindingMapper {

    private NucleiFindingMapper() {}

    /**
     * One finding per (template, matched URL). nuclei prints one JSONL line per named matcher
     * that fired, so tech-detect, waf-detect and http-missing-security-headers report several
     * lines for one URL; they used to be deduplicated on template+URL, keeping whichever matcher
     * came first and silently losing the rest (and making the WAF vendor shown on the attack
     * surface map arbitrary when two matched). They are now merged: every matcher name goes into
     * {@code matcherNames} (sorted), and {@code matcherName} - kept for existing readers - is the
     * first of them, so it no longer depends on nuclei's output order. Merging, rather than keying
     * the asset on the matcher, keeps the asset (and so every existing open finding's key) as it
     * was, and leaves FindingReconciler's collision warning for genuine collisions.
     *
     * <p>Results a native rule already reports are dropped first ({@link NativeRuleDuplicates});
     * for http-missing-security-headers that is per matcher, so the headers no native rule checks
     * still come through, merged.
     */
    public static List<RawFinding> map(List<NucleiFinding> results) {
        Map<String, List<NucleiFinding>> groups = new LinkedHashMap<>();
        for (NucleiFinding result : results) {
            if (NativeRuleDuplicates.forNucleiResult(result.templateId(), result.matcherName()).isPresent()) {
                continue;
            }
            groups.computeIfAbsent(result.templateId() + "|" + assetFor(result), k -> new ArrayList<>()).add(result);
        }
        List<RawFinding> findings = new ArrayList<>();
        for (List<NucleiFinding> group : groups.values()) {
            findings.add(toFinding(group));
        }
        return findings;
    }

    private static String assetFor(NucleiFinding result) {
        return result.matchedAt() != null ? result.matchedAt() : (result.host() != null ? result.host() : "");
    }

    private static RawFinding toFinding(List<NucleiFinding> group) {
        // Same template and URL, so name/description/reference agree; the most severe line leads
        // in case a template's matchers ever carry different severities.
        NucleiFinding rep = group.stream()
                .min(Comparator.comparing((NucleiFinding r) -> severityFor(r.severity())))
                .orElseThrow();

        Map<String, Object> evidence = new LinkedHashMap<>();
        putIfPresent(evidence, "reference", rep.reference());
        putIfPresent(evidence, "cveId", rep.cveId());
        // curlCommand and extractedResults are shown as nuclei captured them - the extracted
        // version, path or snippet is usually what the template exists to report. ThirdPartyEvidence
        // cleans the text (the scanned server chose most of it), masks recognised credentials in
        // place (an Authorization header or cookie in the curl command keeps its name, not its
        // value) and card numbers, and caps lengths and the number of extracted results. nuclei
        // itself runs with -omit-raw, so full requests/responses never reach this mapper.
        putIfPresent(
                evidence,
                "curlCommand",
                ThirdPartyEvidence.text(rep.curlCommand(), ThirdPartyEvidence.MAX_CURL_COMMAND_CHARS));
        // Generic, not waf-detect-specific - same "no per-template special-casing" precedent
        // as everything else here. It just happens to matter most for waf-detect, where each
        // matcher's name IS the vendor identified (e.g. "cloudflare") - see FindingRepository's
        // WAF-status query, the one consumer that reads these keys by name.
        List<String> matcherNames = group.stream()
                .map(NucleiFinding::matcherName)
                .filter(n -> n != null && !n.isBlank())
                .distinct()
                .sorted()
                .toList();
        if (!matcherNames.isEmpty()) {
            evidence.put("matcherName", matcherNames.get(0));
            evidence.put("matcherNames", matcherNames);
        }
        Set<String> extracted = new LinkedHashSet<>();
        group.forEach(r -> extracted.addAll(r.extractedResults()));
        if (!extracted.isEmpty()) {
            List<String> shown = ThirdPartyEvidence.list(
                    extracted, ThirdPartyEvidence.MAX_EXTRACTED_RESULTS, ThirdPartyEvidence.MAX_EXTRACTED_RESULT_CHARS);
            if (!shown.isEmpty()) {
                evidence.put("extractedResults", shown);
            }
        }

        return new RawFinding(
                "NUCLEI_" + rep.templateId(),
                severityFor(rep.severity()),
                Category.WEB_APP,
                rep.name() == null ? "Nuclei finding (template " + rep.templateId() + ")" : rep.name(),
                rep.description() == null ? "" : rep.description(),
                assetFor(rep),
                evidence);
    }

    static Severity severityFor(String nucleiSeverity) {
        if (nucleiSeverity == null) {
            return Severity.INFO;
        }
        return switch (nucleiSeverity.trim().toLowerCase(Locale.ROOT)) {
            case "critical" -> Severity.CRITICAL;
            case "high" -> Severity.HIGH;
            case "medium" -> Severity.MEDIUM;
            case "low" -> Severity.LOW;
            default -> Severity.INFO; // "info", "unknown", anything else
        };
    }

    private static void putIfPresent(Map<String, Object> map, String key, String value) {
        if (value != null && !value.isBlank()) {
            map.put(key, value);
        }
    }
}
