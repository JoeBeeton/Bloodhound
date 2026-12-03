package org.freedonia.bloodhound.worker.modules.common;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class NativeRuleDuplicatesTest {

    /** A rules_catalog VALUES row: ('RULE_ID', 'CATEGORY', 'SEVERITY' - same parse as CompoundRiskEngineTest's guard. */
    private static final Pattern CATALOG_ROW = Pattern.compile(
            "\\(\\s*'([A-Z][A-Z0-9_]+)'\\s*,\\s*'[A-Z_]+'\\s*,\\s*'(?:CRITICAL|HIGH|MEDIUM|LOW|INFO)'");

    private static final Path MIGRATIONS = Path.of("../central-server/src/main/resources/db/migration");

    /**
     * A mapping to a native id that does not exist (a typo, a renamed rule) would silently drop
     * the pass-through result with nothing reporting the issue at all.
     */
    @Test
    void everyMappedNativeRuleExistsInTheCatalogMigrations() throws IOException {
        Set<String> catalog = new TreeSet<>();
        try (Stream<Path> files = Files.list(MIGRATIONS)) {
            for (Path file : files.filter(f -> f.toString().endsWith(".sql")).toList()) {
                Matcher m = CATALOG_ROW.matcher(Files.readString(file));
                while (m.find()) {
                    catalog.add(m.group(1));
                }
            }
        }
        assertThat(catalog).as("sanity: the catalog parse found the seeded rules").hasSizeGreaterThan(100);

        assertThat(NativeRuleDuplicates.nativeRuleIds()).isNotEmpty();
        assertThat(catalog).containsAll(NativeRuleDuplicates.nativeRuleIds());
    }

    @Test
    void zapAlertRef_selectsTheMissingVariantOnly() {
        assertThat(NativeRuleDuplicates.forZapAlert("10038-1", "10038")).map(e -> e.nativeRuleId())
                .contains("HEADER_CSP_MISSING");
        // Report-only CSP is a different condition from "no CSP".
        assertThat(NativeRuleDuplicates.forZapAlert("10038-3", "10038")).isEmpty();
    }

    @Test
    void zapWithoutAlertRef_onlyMatchesSingleAlertPlugins() {
        assertThat(NativeRuleDuplicates.forZapAlert(null, "10021")).map(e -> e.nativeRuleId())
                .contains("HEADER_XCTO_MISSING");
        // An older ZAP that does not say which 10038 alert this is: kept, not guessed.
        assertThat(NativeRuleDuplicates.forZapAlert(null, "10038")).isEmpty();
        assertThat(NativeRuleDuplicates.forZapAlert("", "10038")).isEmpty();
    }

    @Test
    void zapCookieEntries_areRootScoped_headerEntriesAreNot() {
        assertThat(NativeRuleDuplicates.forZapAlert("10010", "10010")).map(e -> e.scope())
                .contains(NativeRuleDuplicates.Scope.ROOT_URL_ONLY);
        assertThat(NativeRuleDuplicates.forZapAlert("10035-1", "10035")).map(e -> e.scope())
                .contains(NativeRuleDuplicates.Scope.ANY_URL);
    }

    @Test
    void broaderZapChecks_areNotMapped() {
        assertThat(NativeRuleDuplicates.forZapAlert("10055-4", "10055")).isEmpty(); // CSP analysis
        assertThat(NativeRuleDuplicates.forZapAlert("10037", "10037")).isEmpty(); // any X-Powered-By
        assertThat(NativeRuleDuplicates.forZapAlert("40012", "40012")).isEmpty(); // reflected XSS
    }

    @Test
    void nuclei_perMatcherEntriesWin_unmappedMatchersAreKept() {
        assertThat(NativeRuleDuplicates.forNucleiResult("http-missing-security-headers", "content-security-policy"))
                .contains("HEADER_CSP_MISSING");
        assertThat(NativeRuleDuplicates.forNucleiResult("http-missing-security-headers", "clear-site-data"))
                .isEmpty();
        assertThat(NativeRuleDuplicates.forNucleiResult("http-missing-security-headers", null)).isEmpty();
        assertThat(NativeRuleDuplicates.forNucleiResult("git-config", null)).contains("EXPOSURE_GIT_CONFIG");
        assertThat(NativeRuleDuplicates.forNucleiResult("phpinfo-files", null)).isEmpty();
        assertThat(NativeRuleDuplicates.forNucleiResult(null, null)).isEmpty();
    }
}
