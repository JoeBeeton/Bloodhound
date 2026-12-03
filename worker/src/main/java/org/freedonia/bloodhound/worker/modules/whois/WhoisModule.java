package org.freedonia.bloodhound.worker.modules.whois;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.ScanModule;
import org.freedonia.bloodhound.common.scanmodule.ScanModuleException;
import org.freedonia.bloodhound.common.scanmodule.ScanTier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class WhoisModule implements ScanModule {

    private static final Logger log = LoggerFactory.getLogger(WhoisModule.class);

    private final WhoisFetcher fetcher = new WhoisFetcher();

    @Override
    public String moduleType() {
        return "WHOIS";
    }

    @Override
    public ScanTier tier() {
        return ScanTier.TIER_1;
    }

    /**
     * Looks up the target's registrable domain, not the target name (see
     * {@link WhoisDecisionLogic#lookupDomain}). Findings use that domain as their asset: for an apex
     * target it is the hostname, exactly as before; for {@code app.example.com} they read
     * "example.com", which is what the expiry/lock/registrar facts are about. An org with both
     * {@code example.com} and {@code app.example.com} as targets gets the same WHOIS facts on
     * each - one finding per target, the same asset on both, so the duplication is visible as such
     * rather than looking like two different domains. WhoisIngestionService diffs each target's
     * own history, which now consistently tracks the registrable domain's registration.
     */
    @Override
    public ModuleResult execute(ScanContext context) throws ScanModuleException {
        Optional<String> domain = WhoisDecisionLogic.lookupDomain(context.hostname());
        if (domain.isEmpty()) {
            log.info(
                    "WHOIS skipped for {}: no registration of its own (private-suffix platform name, public suffix "
                            + "or IP literal)",
                    context.hostname());
            // Empty metadata: WhoisIngestionService then records nothing, rather than an all-null
            // row that would hide the previous registrar from the next comparison.
            return new ModuleResult(List.of(), Map.of());
        }
        WhoisFields fields = fetcher.fetch(domain.get());
        List<RawFinding> findings = WhoisDecisionLogic.decide(domain.get(), fields, Instant.now());

        // Carried in rawMetadata, not as findings: WHOIS_REGISTRANT_CHANGED needs this target's
        // history, which only central-server's WhoisIngestionService can see (see its class comment).
        Map<String, Object> rawMetadata = new HashMap<>();
        rawMetadata.put("registrar", fields.registrar());
        rawMetadata.put("createdDate", fields.createdDate() == null ? null : fields.createdDate().toString());
        rawMetadata.put("expiryDate", fields.expiryDate() == null ? null : fields.expiryDate().toString());
        rawMetadata.put("registrantOrg", fields.registrantOrg());
        rawMetadata.put("nameServers", fields.nameServers());
        rawMetadata.put("raw", fields.raw());
        rawMetadata.put("viaFallback", fields.viaFallback());
        // The domain the record belongs to - WhoisIngestionService uses it as the asset of the
        // WHOIS_REGISTRANT_CHANGED finding it synthesizes, matching the findings above.
        rawMetadata.put("queriedDomain", domain.get());

        return new ModuleResult(findings, rawMetadata);
    }
}
