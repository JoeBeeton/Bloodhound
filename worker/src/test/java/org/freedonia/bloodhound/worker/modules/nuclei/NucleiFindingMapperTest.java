package org.freedonia.bloodhound.worker.modules.nuclei;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.junit.jupiter.api.Test;

class NucleiFindingMapperTest {

    private static NucleiFinding finding(String templateId, String severity, String matchedAt) {
        return new NucleiFinding(templateId, "Test Finding", severity, "A test description.", "example.com",
                matchedAt, "https://example.org/ref", List.of(), null, null, null);
    }

    @Test
    void emptyResults_noFindings() {
        assertThat(NucleiFindingMapper.map(List.of())).isEmpty();
    }

    @Test
    void basicResult_mappedWithRuleIdPrefixedTemplateId() {
        List<RawFinding> findings =
                NucleiFindingMapper.map(List.of(finding("waf-detect", "info", "http://example.com")));
        assertThat(findings).hasSize(1);
        RawFinding f = findings.get(0);
        assertThat(f.ruleId()).isEqualTo("NUCLEI_waf-detect");
        assertThat(f.severity().name()).isEqualTo("INFO");
        assertThat(f.category().name()).isEqualTo("WEB_APP");
        assertThat(f.affectedAsset()).isEqualTo("http://example.com");
        assertThat(f.title()).isEqualTo("Test Finding");
        assertThat(f.evidence()).containsEntry("reference", "https://example.org/ref");
    }

    @Test
    void severityMapping_allFiveLevelsPlusUnknown() {
        assertThat(NucleiFindingMapper.severityFor("critical").name()).isEqualTo("CRITICAL");
        assertThat(NucleiFindingMapper.severityFor("high").name()).isEqualTo("HIGH");
        assertThat(NucleiFindingMapper.severityFor("medium").name()).isEqualTo("MEDIUM");
        assertThat(NucleiFindingMapper.severityFor("low").name()).isEqualTo("LOW");
        assertThat(NucleiFindingMapper.severityFor("info").name()).isEqualTo("INFO");
        assertThat(NucleiFindingMapper.severityFor("unknown").name()).isEqualTo("INFO");
        assertThat(NucleiFindingMapper.severityFor(null).name()).isEqualTo("INFO");
    }

    @Test
    void severityMapping_caseInsensitive() {
        assertThat(NucleiFindingMapper.severityFor("CRITICAL").name()).isEqualTo("CRITICAL");
        assertThat(NucleiFindingMapper.severityFor("High").name()).isEqualTo("HIGH");
    }

    @Test
    void duplicateTemplateAndUrl_dedupedToOneFinding() {
        List<NucleiFinding> results = List.of(
                finding("waf-detect", "info", "http://example.com"),
                finding("waf-detect", "info", "http://example.com"));
        assertThat(NucleiFindingMapper.map(results)).hasSize(1);
    }

    @Test
    void sameTemplateDifferentUrl_bothKept() {
        List<NucleiFinding> results = List.of(
                finding("exposed-panel", "medium", "http://example.com/admin"),
                finding("exposed-panel", "medium", "http://example.com/manager"));
        assertThat(NucleiFindingMapper.map(results)).hasSize(2);
    }

    @Test
    void nullMatchedAt_fallsBackToHost() {
        NucleiFinding result =
                new NucleiFinding("t", "Name", "info", "desc", "example.com", null, null, List.of(), null, null, null);
        RawFinding f = NucleiFindingMapper.map(List.of(result)).get(0);
        assertThat(f.affectedAsset()).isEqualTo("example.com");
    }

    @Test
    void missingName_fallsBackToTemplateIdInTitle() {
        NucleiFinding result = new NucleiFinding(
                "mystery-template", null, "low", null, "example.com", "http://example.com", null, List.of(), null, null, null);
        RawFinding f = NucleiFindingMapper.map(List.of(result)).get(0);
        assertThat(f.title()).isEqualTo("Nuclei finding (template mystery-template)");
        assertThat(f.description()).isEqualTo("");
    }

    @Test
    void cveId_includedInEvidenceAsIs() {
        NucleiFinding result = new NucleiFinding(
                "cve-2021-12345", "Some CVE", "critical", "desc", "example.com", "http://example.com",
                null, List.of("v1.2.3"), "curl ...", "CVE-2021-12345", null);
        RawFinding f = NucleiFindingMapper.map(List.of(result)).get(0);
        assertThat(f.evidence()).containsEntry("cveId", "CVE-2021-12345");
    }

    /**
     * A security review found curlCommand/extractedResults copied verbatim - nuclei's exposure
     * templates are deliberately written to pull out tokens, keys, and file snippets, and this
     * mapper was the one place in the pipeline still showing them in full. Neither the raw value
     * ("curl ..." / "v1.2.3") nor any literal substring of it should appear anywhere in the
     * finding's evidence.
     */
    @Test
    void curlCommandAndExtractedResults_areRedactedNotCopiedVerbatim() {
        NucleiFinding result = new NucleiFinding(
                "cve-2021-12345", "Some CVE", "critical", "desc", "example.com", "http://example.com",
                null, List.of("v1.2.3"), "curl -H 'Authorization: Bearer s3cr3t'", "CVE-2021-12345", null);
        RawFinding f = NucleiFindingMapper.map(List.of(result)).get(0);

        assertThat(f.evidence().get("curlCommand")).asString().doesNotContain("s3cr3t").contains("[redacted,");
        @SuppressWarnings("unchecked")
        List<String> extracted = (List<String>) f.evidence().get("extractedResults");
        assertThat(extracted).hasSize(1);
        assertThat(extracted.get(0)).doesNotContain("v1.2.3").contains("[redacted,");
    }

    /** waf-detect's matcher name IS the vendor identified - see NucleiFindingMapper's own comment. */
    @Test
    void matcherName_includedInEvidenceWhenPresent() {
        NucleiFinding result = new NucleiFinding(
                "waf-detect", "WAF Detection", "info", "desc", "asda.example.co.uk", "https://asda.example.co.uk",
                null, List.of(), null, null, "cloudflare");
        RawFinding f = NucleiFindingMapper.map(List.of(result)).get(0);
        assertThat(f.evidence()).containsEntry("matcherName", "cloudflare");
    }

    @Test
    void nullMatcherName_omittedFromEvidence() {
        RawFinding f = NucleiFindingMapper.map(List.of(finding("tech-detect", "info", "http://example.com")))
                .get(0);
        assertThat(f.evidence()).doesNotContainKey("matcherName");
    }

    private static NucleiFinding matcher(String templateId, String matchedAt, String matcherName) {
        return new NucleiFinding(templateId, "Test Finding", "info", "desc", "example.com", matchedAt,
                null, List.of(), null, null, matcherName);
    }

    /** waf-detect prints one line per vendor signature that matched; none may be lost. */
    @Test
    void severalMatchersAtOneUrl_mergeIntoOneFinding_withEveryMatcherName() {
        List<RawFinding> findings = NucleiFindingMapper.map(List.of(
                matcher("waf-detect", "https://www.example.com", "cloudflare"),
                matcher("waf-detect", "https://www.example.com", "akamai"),
                matcher("waf-detect", "https://www.example.com", "cloudflare")));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).affectedAsset()).isEqualTo("https://www.example.com");
        assertThat(findings.get(0).evidence().get("matcherNames")).asList().containsExactly("akamai", "cloudflare");
        // The single-name key existing readers use no longer depends on nuclei's output order.
        assertThat(findings.get(0).evidence()).containsEntry("matcherName", "akamai");
    }

    @Test
    void mergedFinding_isTheSameWhateverOrderNucleiPrintedTheMatchersIn() {
        NucleiFinding a = matcher("tech-detect", "https://www.example.com", "nginx");
        NucleiFinding b = matcher("tech-detect", "https://www.example.com", "php");

        assertThat(NucleiFindingMapper.map(List.of(a, b))).isEqualTo(NucleiFindingMapper.map(List.of(b, a)));
    }

    @Test
    void mergedFinding_unionsExtractedResults() {
        NucleiFinding a = new NucleiFinding("tech-detect", "Tech", "info", "d", "example.com", "https://example.com",
                null, List.of("1.0"), null, null, "nginx");
        NucleiFinding b = new NucleiFinding("tech-detect", "Tech", "info", "d", "example.com", "https://example.com",
                null, List.of("8.2"), null, null, "php");

        RawFinding f = NucleiFindingMapper.map(List.of(a, b)).get(0);

        assertThat(f.evidence().get("extractedResults")).asList().hasSize(2);
    }

    @Test
    void missingSecurityHeaders_nativeCoveredMatchersDropped_restMerged() {
        String url = "https://www.example.com";
        List<RawFinding> findings = NucleiFindingMapper.map(List.of(
                matcher("http-missing-security-headers", url, "content-security-policy"),
                matcher("http-missing-security-headers", url, "strict-transport-security"),
                matcher("http-missing-security-headers", url, "clear-site-data"),
                matcher("http-missing-security-headers", url, "x-permitted-cross-domain-policies")));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).evidence().get("matcherNames")).asList()
                .containsExactly("clear-site-data", "x-permitted-cross-domain-policies");
    }

    @Test
    void templateWhollyCoveredByANativeRule_isDropped() {
        List<RawFinding> findings = NucleiFindingMapper.map(List.of(
                matcher("git-config", "https://www.example.com/.git/config", null),
                matcher("http-missing-security-headers", "https://www.example.com", "x-frame-options"),
                matcher("exposed-panel", "https://www.example.com/admin", null)));

        assertThat(findings).extracting(RawFinding::ruleId).containsExactly("NUCLEI_exposed-panel");
    }
}
