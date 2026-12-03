package org.freedonia.bloodhound.worker.modules.typosquat;

import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.net.RegistrableDomains;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.common.scanmodule.ScanTier;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Brand-protection scan: generates typosquat/lookalike-domain candidates for
 * the target's own root hostname (not its subdomains - lookalikes are of the
 * brand/root domain, so this is never one of SUBDOMAIN_FANOUT_MODULE_TYPES on
 * the central-server side), checks which are registered, and reports both the
 * findings (RawFinding, same as most other modules - registration status is
 * knowable within this one scan, no target history needed) and the full
 * checked-candidate list via rawMetadata (for central-server to persist into
 * typosquat_candidates for tracking/UI display, mirroring how TECH_FINGERPRINT
 * hands back structured per-hostname data).
 *
 * <p>A candidate whose DNS lookups got no answer this run ({@link TyposquatChecker.Evaluation})
 * yields no finding, and its rules are listed per candidate domain under
 * {@link UnevaluatedRules#BY_HOST_METADATA_KEY} (the findings' affected_asset is the candidate
 * domain) so its open findings are neither resolved nor re-created. One whose registration itself
 * is unknown is also left out of the persisted candidate list, so typosquat_candidates keeps its
 * last known state instead of flipping to unregistered.
 */
@Component
public class TyposquatMonitorModule implements ScanModule {

    private static final Logger log = LoggerFactory.getLogger(TyposquatMonitorModule.class);

    /** Every rule a candidate's findings can carry - see TyposquatDecisionLogic. */
    static final List<String> CANDIDATE_RULES = List.of(
            "TYPOSQUAT_DOMAIN_REGISTERED", "BRAND_TYPOSQUAT_MX_CONFIGURED", "BRAND_TYPOSQUAT_HOSTING_LIVE_SITE");

    private final TyposquatChecker checker;

    @Autowired
    public TyposquatMonitorModule(
            @Value("${bloodhound.worker.screenshotter.base-url:http://screenshotter:3000}") String screenshotterBaseUrl,
            @Value("${bloodhound.worker.screenshotter.api-key:}") String screenshotterApiKey) {
        this(new TyposquatChecker(new TyposquatScreenshotter(screenshotterBaseUrl, screenshotterApiKey)));
    }

    /** For tests: a checker built on fakes. */
    TyposquatMonitorModule(TyposquatChecker checker) {
        this.checker = checker;
    }

    @Override
    public String moduleType() {
        return "TYPOSQUAT_MONITOR";
    }

    @Override
    public ScanTier tier() {
        return ScanTier.TIER_1;
    }

    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        // Lookalikes are of the brand's organizational domain: for a sub-domain target
        // (app.example.com) that is example.com, which is also the right baseline for the
        // screenshot comparison and the brand MX/NS a defensive registration would point at -
        // a sub-domain usually has no NS of its own, so brand-controlled lookalikes went unrecognised.
        String brandDomain = RegistrableDomains.organizationalDomain(context.hostname()).orElse(context.hostname());
        List<PermutationGenerator.Candidate> candidates = PermutationGenerator.generate(brandDomain);
        TyposquatChecker.CheckResult checkResult = checker.check(brandDomain, candidates);
        List<TyposquatChecker.CheckedCandidate> checked = checkResult.candidates();
        List<RawFinding> findings = TyposquatDecisionLogic.decide(checked);

        List<Map<String, Object>> candidateMetadata = new ArrayList<>();
        Map<String, List<String>> unevaluatedByCandidate = new TreeMap<>();
        for (TyposquatChecker.CheckedCandidate candidate : checked) {
            if (!candidate.evaluated()) {
                unevaluatedByCandidate.put(candidate.domain(), CANDIDATE_RULES);
            }
            if (candidate.evaluation() == TyposquatChecker.Evaluation.REGISTRATION_UNKNOWN) {
                continue;
            }
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("domain", candidate.domain());
            entry.put("permutationType", candidate.permutationType());
            // A wildcard-artifact candidate technically resolves, but that resolution came from its
            // parent zone answering for literally any subdomain, not from anyone registering this
            // specific label - treated as unregistered here (not just excluded from findings, see
            // TyposquatDecisionLogic) so it also never shows up in the target's tracked "Brand
            // protection" candidate list, which is driven by is_registered independent of findings.
            boolean isRegistered = !candidate.resolvedIps().isEmpty() && !candidate.wildcardArtifact();
            entry.put("isRegistered", isRegistered);
            entry.put("resolvedIp", isRegistered ? candidate.resolvedIps().get(0) : null);
            entry.put("registrationDate", isRegistered && candidate.registrationDate() != null
                    ? candidate.registrationDate().toString()
                    : null);
            entry.put("visualSimilarityPercent", isRegistered ? candidate.visualSimilarityPercent() : null);
            // Base64 in the JSON metadata blob (not a separate upload channel) - same pattern the
            // rest of this module's result already uses to hand structured data back to
            // central-server for persistence (see TyposquatIngestionService). Screenshots are
            // deliberately small (800x600, see TyposquatScreenshotter) so this stays a modest
            // handful of KB per genuine candidate, not a bulk-transfer concern.
            entry.put(
                    "screenshotBase64",
                    isRegistered && candidate.screenshotPng() != null
                            ? Base64.getEncoder().encodeToString(candidate.screenshotPng())
                            : null);
            candidateMetadata.add(entry);
        }

        Map<String, Object> rawMetadata = new LinkedHashMap<>();
        rawMetadata.put("candidates", candidateMetadata);
        rawMetadata.put("generated", candidates.size());
        // The real target's own homepage screenshot - the visual-similarity baseline every
        // candidate above was already compared against, handed back here too so central-server
        // can persist it for a side-by-side display, not just as an internal hashing input.
        rawMetadata.put(
                "realSiteScreenshotBase64",
                checkResult.realSiteScreenshotPng() != null
                        ? Base64.getEncoder().encodeToString(checkResult.realSiteScreenshotPng())
                        : null);
        if (!unevaluatedByCandidate.isEmpty()) {
            // Logged every run: a candidate whose lookups always fail keeps its open findings
            // open indefinitely, and this is how that gets noticed.
            log.warn(
                    "TYPOSQUAT_MONITOR for {}: {} of {} candidates could not be evaluated (DNS lookup got no "
                            + "answer) - leaving their findings as they are; e.g. {}",
                    brandDomain,
                    unevaluatedByCandidate.size(),
                    checked.size(),
                    unevaluatedByCandidate.keySet().stream().limit(10).toList());
            rawMetadata.put(UnevaluatedRules.BY_HOST_METADATA_KEY, unevaluatedByCandidate);
            rawMetadata.put("candidatesUnevaluated", unevaluatedByCandidate.size());
        }
        return new ModuleResult(findings, rawMetadata);
    }
}
