package org.freedonia.bloodhound.worker.modules.zap;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.freedonia.bloodhound.common.findings.Category;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.findings.Severity;
import org.freedonia.bloodhound.worker.modules.ThirdPartyEvidence;
import org.junit.jupiter.api.Test;

class ZapAlertMapperTest {

    private static ZapAlert alert(String pluginId, String risk, String url) {
        return new ZapAlert(
                pluginId, "Alert " + pluginId, risk, "High", "description", "solution", "reference", url, "", "", "");
    }

    @Test
    void mapsAllFourRiskLevels() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                alert("1", "High", "http://juiceshop.local/a"),
                alert("2", "Medium", "http://juiceshop.local/b"),
                alert("3", "Low", "http://juiceshop.local/c"),
                alert("4", "Informational", "http://juiceshop.local/d")));

        assertThat(findings).hasSize(4);
        assertThat(findings.get(0).severity()).isEqualTo(Severity.HIGH);
        assertThat(findings.get(1).severity()).isEqualTo(Severity.MEDIUM);
        assertThat(findings.get(2).severity()).isEqualTo(Severity.LOW);
        assertThat(findings.get(3).severity()).isEqualTo(Severity.INFO);
    }

    @Test
    void unrecognizedRiskDefaultsToInfoRatherThanThrowing() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(alert("1", "SomeFutureRiskLevel", "http://x/")));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).severity()).isEqualTo(Severity.INFO);
    }

    @Test
    void everyFindingUsesWebAppCategoryOutsideTheScoringWeightTable() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(alert("1", "High", "http://x/")));

        assertThat(findings.get(0).category()).isEqualTo(Category.WEB_APP);
    }

    @Test
    void ruleIdIsPluginIdPrefixed() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(alert("40012", "High", "http://x/")));

        assertThat(findings.get(0).ruleId()).isEqualTo("ZAP_ALERT_40012");
    }

    @Test
    void dedupesSamePluginAndUrl() {
        // ZAP can report the same (plugin, url) pair more than once - e.g. once
        // per parameter tested - the module should collapse these to one finding.
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                alert("40018", "High", "http://juiceshop.local/rest/user/login"),
                alert("40018", "High", "http://juiceshop.local/rest/user/login"),
                alert("40018", "High", "http://juiceshop.local/rest/products/search")));

        assertThat(findings).hasSize(2);
    }

    @Test
    void evidenceCarriesSolutionReferenceAndConfidenceAsIs() {
        ZapAlert alert = new ZapAlert(
                "40012",
                "Cross Site Scripting (Reflected)",
                "High",
                "High",
                "XSS description",
                "Sanitize user input",
                "https://owasp.org/xss",
                "http://juiceshop.local/search?q=%3Cscript%3E",
                "q",
                "<script>alert(1)</script>",
                null);

        List<RawFinding> findings = ZapAlertMapper.map(List.of(alert));

        assertThat(findings.get(0).evidence())
                .containsEntry("solution", "Sanitize user input")
                .containsEntry("reference", "https://owasp.org/xss")
                .containsEntry("confidence", "High");
    }

    /** The matched text is the finding: a reflected payload is shown as ZAP captured it. */
    @Test
    void paramAndEvidence_areShownAsCaptured() {
        ZapAlert alert = new ZapAlert(
                "40012",
                "Cross Site Scripting (Reflected)",
                "High",
                "High",
                "XSS description",
                "Sanitize user input",
                "https://owasp.org/xss",
                "http://app.example.com/search?q=%3Cscript%3E",
                "q",
                "<script>alert(1)</script>",
                null);

        RawFinding finding = ZapAlertMapper.map(List.of(alert)).get(0);

        assertThat(finding.evidence()).containsEntry("param", "q").containsEntry("evidence", "<script>alert(1)</script>");
    }

    /**
     * A version-leak alert's whole point is the header value; it used to be stored as a hash.
     * (10037, X-Powered-By: 10036's Server-header twin is dropped as HEADER_SERVER_BANNER_VERBOSE's
     * duplicate, see NativeRuleDuplicates.)
     */
    @Test
    void versionLeak_showsTheHeaderValue() {
        ZapAlert alert = new ZapAlert(
                "10037", "Server Leaks Information via \"X-Powered-By\" HTTP Response Header Field(s)", "Low",
                "Medium", "desc", "sol", "ref", "https://app.example.com/", "", "X-Powered-By: PHP/8.1.2", null);

        RawFinding finding = ZapAlertMapper.map(List.of(alert)).get(0);

        assertThat(finding.evidence()).containsEntry("evidence", "X-Powered-By: PHP/8.1.2");
    }

    @Test
    void credentialInEvidence_isMaskedInPlace() {
        ZapAlert alert = new ZapAlert(
                "10111", "Authentication Request Identified", "Informational", "High", "desc", "sol", "ref",
                "https://app.example.com/login", "user",
                "Authorization: Bearer not-a-real-token-just-a-test-fixture", null);

        String evidence = (String) ZapAlertMapper.map(List.of(alert)).get(0).evidence().get("evidence");

        assertThat(evidence).startsWith("Authorization: Bearer ").doesNotContain("real-token-just-a-test");
    }

    @Test
    void controlCharactersAndEscapesAreStripped_lengthCapped() {
        ZapAlert alert = new ZapAlert(
                "10023", "Information Disclosure - Debug Error Messages", "Low", "Medium", "desc", "sol", "ref",
                "https://app.example.com/", "", "\u001b[31mFatal\u001b[0m error\u0000 \u00e9t\u00e9\r\nline2"
                        + "x".repeat(5000), null);

        String evidence = (String) ZapAlertMapper.map(List.of(alert)).get(0).evidence().get("evidence");

        assertThat(evidence).startsWith("Fatal error \u00e9t\u00e9\nline2xxx").endsWith("...[truncated]");
        assertThat(evidence).hasSize(ThirdPartyEvidence.MAX_EVIDENCE_CHARS);
    }

    /** ZAP's PII alerts: the evidence is the personal data, so none of it is stored. */
    @Test
    void personalDataAlert_evidenceMaskedWhole_paramNameKept() {
        ZapAlert pii = new ZapAlert(
                "10062", "PII Disclosure", "High", "High", "desc", "sol", "ref", "https://app.example.com/account",
                "", "4111111111111111", null);
        ZapAlert inUrl = new ZapAlert(
                "10024", "Information Disclosure - Sensitive Information in URL", "Informational", "Medium", "desc",
                "sol", "ref", "https://app.example.com/?email=someone@example.com", "email", "someone@example.com",
                null);

        List<RawFinding> findings = ZapAlertMapper.map(List.of(pii, inUrl));

        assertThat(findings.get(0).evidence()).containsEntry("evidence", "[personal data masked, 16 chars]");
        assertThat(findings.get(1).evidence())
                .containsEntry("evidence", "[personal data masked, 19 chars]")
                .containsEntry("param", "email");
    }

    @Test
    void blankOptionalFieldsAreOmittedFromEvidenceRatherThanStoredEmpty() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(alert("1", "High", "http://x/")));

        // alert() helper sets param/evidence to "" - those shouldn't pollute
        // evidence with empty-string noise.
        assertThat(findings.get(0).evidence()).doesNotContainKeys("param", "evidence");
    }

    @Test
    void missingNameFallsBackToPluginIdBasedTitleRatherThanNull() {
        ZapAlert alert = new ZapAlert("999", null, "Low", null, null, null, null, "http://x/", null, null, null);

        List<RawFinding> findings = ZapAlertMapper.map(List.of(alert));

        assertThat(findings.get(0).title()).contains("999");
        assertThat(findings.get(0).description()).isEmpty();
    }

    /**
     * The actual point of this fix: plugin 10003's (Vulnerable JS Library) description/solution
     * are the exact same static blurb regardless of which library or CVE was actually found -
     * confirmed live on a real finding ("The identified library appears to be vulnerable." / "...
     * version 17.1.0" in evidence, with no library name or CVE anywhere visible). ZAP's "other"
     * field is where retire.js puts that specific detail; it must survive into the finding.
     */
    @Test
    void otherInfo_getsAppendedToDescription_whenPresent() {
        ZapAlert alert = new ZapAlert(
                "10003",
                "Vulnerable JS Library",
                "High",
                "Medium",
                "The identified library appears to be vulnerable.",
                "Upgrade to the latest version of the affected library.",
                "https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/",
                "https://aa.example.finance/chunk-G732X7F2.js",
                null,
                "[\"ng-version\",\"17.1.0\"]",
                "CVE-2024-21490: Angular, version 17.1.0, is vulnerable to a ReDoS issue. "
                        + "Upgrade to version 17.3.0 or later.");

        List<RawFinding> findings = ZapAlertMapper.map(List.of(alert));

        assertThat(findings.get(0).description())
                .contains("The identified library appears to be vulnerable.")
                .contains("CVE-2024-21490")
                .contains("Angular, version 17.1.0")
                .contains("Upgrade to version 17.3.0 or later.");
        assertThat(findings.get(0).evidence().get("other")).asString().contains("CVE-2024-21490");
    }

    @Test
    void otherInfo_absent_descriptionIsJustTheGenericBlurb() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(alert("10003", "High", "http://x/")));

        assertThat(findings.get(0).description()).isEqualTo("description");
        assertThat(findings.get(0).evidence()).doesNotContainKey("other");
    }

    /** The ids in ZapNoiseRules were the top ZAP producers in the live findings table and carry no signal. */
    @Test
    void noiseOnlyPluginIds_areDroppedRegardlessOfRisk() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                alert("10104", "Informational", "http://juiceshop.local/a"), // User Agent Fuzzer
                alert("10109", "Informational", "http://juiceshop.local/a"), // Modern Web Application
                alert("10096", "Low", "http://juiceshop.local/a"), // Timestamp Disclosure
                alert("10038", "Medium", "http://juiceshop.local/a"))); // CSP header not set - real

        assertThat(findings).extracting(RawFinding::ruleId).containsExactly("ZAP_ALERT_10038");
    }

    @Test
    void everyDisabledScannerIdIsAlsoIgnoredAtMapping() {
        assertThat(ZapNoiseRules.IGNORED_PLUGIN_IDS)
                .containsAll(ZapNoiseRules.ACTIVE_SCANNER_IDS)
                .containsAll(ZapNoiseRules.PASSIVE_SCANNER_IDS);
    }

    // --- per-host aggregation, native duplicates, confidence ---------------------------------

    private static ZapAlert full(String pluginId, String alertRef, String name, String risk, String confidence,
            String url, String param) {
        return new ZapAlert(pluginId, name, risk, confidence, "description", "solution", "reference", url, param,
                "", "", alertRef);
    }

    @Test
    void siteWideHeaderAlert_becomesOneFindingPerHost_withTheUrlsInEvidence() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                full("10037", "10037", "X-Powered-By", "Low", "Medium", "https://app.example.com/b", null),
                full("10037", "10037", "X-Powered-By", "Low", "Medium", "https://app.example.com/", null),
                full("10037", "10037", "X-Powered-By", "Low", "Medium", "https://App.Example.com/a?x=1", null)));

        assertThat(findings).hasSize(1);
        RawFinding f = findings.get(0);
        assertThat(f.ruleId()).isEqualTo("ZAP_ALERT_10037");
        assertThat(f.affectedAsset()).isEqualTo("app.example.com");
        assertThat(f.evidence().get("urls")).asList().containsExactly(
                "https://App.Example.com/a?x=1", "https://app.example.com/", "https://app.example.com/b");
        assertThat(f.evidence()).containsEntry("urlCount", 3);
    }

    @Test
    void perHostUrlList_isBounded_butTheCountIsNot() {
        List<ZapAlert> alerts = new java.util.ArrayList<>();
        for (int i = 0; i < 15; i++) {
            alerts.add(full("10037", "10037", "X-Powered-By", "Low", "Medium", "https://app.example.com/p" + i, null));
        }

        RawFinding f = ZapAlertMapper.map(alerts).get(0);

        assertThat(f.evidence().get("urls")).asList().hasSize(ZapAlertMapper.MAX_URLS_IN_EVIDENCE);
        assertThat(f.evidence()).containsEntry("urlCount", 15);
    }

    @Test
    void activeInjectionAlert_staysOnePerUrl() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                full("40018", "40018", "SQL Injection", "High", "Medium", "https://app.example.com/login", "user"),
                full("40018", "40018", "SQL Injection", "High", "Medium", "https://app.example.com/search", "q")));

        assertThat(findings).extracting(RawFinding::affectedAsset)
                .containsExactly("https://app.example.com/login", "https://app.example.com/search");
        assertThat(findings.get(0).evidence()).doesNotContainKeys("urls", "urlCount");
    }

    @Test
    void contentAlertNotOnTheSiteWideList_staysOnePerUrl() {
        // 10003 names a different library per URL - merging would lose all but one.
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                full("10003", "10003", "Vulnerable JS Library", "Medium", "Medium", "https://app.example.com/a.js", null),
                full("10003", "10003", "Vulnerable JS Library", "Medium", "Medium", "https://app.example.com/b.js", null)));

        assertThat(findings).hasSize(2);
    }

    @Test
    void cookieAlerts_onePerCookiePerHost_inTheNativeCookieAssetShape() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                full("10010", "10010", "Cookie No HttpOnly Flag", "Low", "Medium", "https://app.example.com/login", "sid"),
                full("10010", "10010", "Cookie No HttpOnly Flag", "Low", "Medium", "https://app.example.com/cart", "sid"),
                full("10010", "10010", "Cookie No HttpOnly Flag", "Low", "Medium", "https://app.example.com/cart", "cart")));

        assertThat(findings).extracting(RawFinding::affectedAsset)
                .containsExactlyInAnyOrder("app.example.com: sid", "app.example.com: cart");
    }

    @Test
    void nativeDuplicate_isDropped_otherAlertsOfTheSamePluginAreKept() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                full("10038", "10038-1", "Content Security Policy (CSP) Header Not Set", "Medium", "High",
                        "https://app.example.com/", null),
                full("10038", "10038-3", "Content Security Policy (CSP) Report-Only Header Found", "Informational", "High",
                        "https://app.example.com/a", null),
                full("10035", "10035-1", "Strict-Transport-Security Header Not Set", "Low", "High",
                        "https://app.example.com/", null),
                full("10021", "10021", "X-Content-Type-Options Header Missing", "Low", "Medium",
                        "https://app.example.com/", null)));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).title()).isEqualTo("Content Security Policy (CSP) Report-Only Header Found");
    }

    @Test
    void cookieDuplicate_droppedOnlyWhenTheCookieIsAlsoSetAtTheRoot() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                // "sid" is set by the root response - the one the native cookie rules judge.
                full("10011", "10011", "Cookie Without Secure Flag", "Low", "Medium", "https://app.example.com/", "sid"),
                full("10011", "10011", "Cookie Without Secure Flag", "Low", "Medium", "https://app.example.com/a", "sid"),
                // "auth" only appears on /login: native never saw it.
                full("10011", "10011", "Cookie Without Secure Flag", "Low", "Medium", "https://app.example.com/login", "auth")));

        assertThat(findings).extracting(RawFinding::affectedAsset).containsExactly("app.example.com: auth");
    }

    @Test
    void falsePositiveConfidence_isDropped() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                full("40012", "40012", "XSS", "High", "False Positive", "https://app.example.com/a", "q")));

        assertThat(findings).isEmpty();
    }

    @Test
    void lowConfidence_isKeptOneSeverityLower_withZapsRiskInEvidence() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                full("40012", "40012", "XSS", "High", "Low", "https://app.example.com/a", "q"),
                full("10027", "10027", "Suspicious Comments", "Informational", "Low", "https://app.example.com/b", null)));

        assertThat(findings.get(0).severity()).isEqualTo(Severity.MEDIUM);
        assertThat(findings.get(0).evidence())
                .containsEntry("confidence", "Low")
                .containsEntry("lowConfidenceSeverityLoweredFrom", "HIGH");
        assertThat(findings.get(1).severity()).isEqualTo(Severity.INFO);
        assertThat(findings.get(1).evidence()).doesNotContainKey("lowConfidenceSeverityLoweredFrom");
    }

    @Test
    void mediumAndHighConfidence_keepZapsSeverity() {
        assertThat(ZapAlertMapper.effectiveSeverity(full("1", "1", "n", "High", "Medium", "https://a.example.com/", null)))
                .isEqualTo(Severity.HIGH);
        assertThat(ZapAlertMapper.effectiveSeverity(full("1", "1", "n", "High", "Confirmed", "https://a.example.com/", null)))
                .isEqualTo(Severity.HIGH);
        assertThat(ZapAlertMapper.effectiveSeverity(full("1", "1", "n", "High", null, "https://a.example.com/", null)))
                .isEqualTo(Severity.HIGH);
    }

    @Test
    void perHostGroup_takesTheMostSevereAlert_andNamesTheOthers_regardlessOfOrder() {
        ZapAlert wildcard = full("10055", "10055-4", "CSP: Wildcard Directive", "Medium", "High",
                "https://app.example.com/b", null);
        ZapAlert styleInline = full("10055", "10055-6", "CSP: style-src unsafe-inline", "Low", "High",
                "https://app.example.com/a", null);

        RawFinding forward = ZapAlertMapper.map(List.of(styleInline, wildcard)).get(0);
        RawFinding backward = ZapAlertMapper.map(List.of(wildcard, styleInline)).get(0);

        assertThat(forward).isEqualTo(backward);
        assertThat(forward.title()).isEqualTo("CSP: Wildcard Directive");
        assertThat(forward.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(forward.evidence().get("alerts")).asList()
                .containsExactly("CSP: Wildcard Directive", "CSP: style-src unsafe-inline");
    }

    @Test
    void siteWideAlertWithoutAParseableHost_fallsBackToItsUrl() {
        List<RawFinding> findings = ZapAlertMapper.map(List.of(
                full("10037", "10037", "X-Powered-By", "Low", "Medium", "not a url", null)));

        assertThat(findings.get(0).affectedAsset()).isEqualTo("not a url");
    }

    @Test
    void rootUrl_detection() {
        assertThat(ZapAlertMapper.isRootUrl("https://app.example.com")).isTrue();
        assertThat(ZapAlertMapper.isRootUrl("https://app.example.com/")).isTrue();
        assertThat(ZapAlertMapper.isRootUrl("https://app.example.com/?a=1")).isFalse();
        assertThat(ZapAlertMapper.isRootUrl("https://app.example.com/login")).isFalse();
        assertThat(ZapAlertMapper.isRootUrl(null)).isFalse();
    }
}
