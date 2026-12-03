package org.freedonia.bloodhound.worker.modules.appstore;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.common.scanmodule.ScanContext;
import org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules;
import org.junit.jupiter.api.Test;

class AppStoreMonitorModuleTest {

    @Test
    void brandTerm_usesFirstLabelOnly() {
        assertThat(AppStoreMonitorModule.brandTerm("example.co.uk")).isEqualTo("example");
        assertThat(AppStoreMonitorModule.brandTerm("monzo.com")).isEqualTo("monzo");
        assertThat(AppStoreMonitorModule.brandTerm("118118money.com")).isEqualTo("118118money");
    }

    @Test
    void brandTerm_lowercased() {
        assertThat(AppStoreMonitorModule.brandTerm("EXAMPLE.CO.UK")).isEqualTo("example");
    }

    @Test
    void brandTerm_tooShort_returnsNull() {
        assertThat(AppStoreMonitorModule.brandTerm("ab.com")).isNull();
    }

    @Test
    void brandTerm_exactlyMinLength_returned() {
        assertThat(AppStoreMonitorModule.brandTerm("abc.com")).isEqualTo("abc");
    }

    /** The old first-label split searched the stores for the service name ("app") of a sub-domain target. */
    @Test
    void brandTerm_subdomainTarget_usesTheOrganizationalLabel() {
        assertThat(AppStoreMonitorModule.brandTerm("app.example.com")).isEqualTo("example");
        assertThat(AppStoreMonitorModule.brandTerm("shop.example.co.uk")).isEqualTo("example");
    }

    // ---- a failed store search is not "no impersonating apps" ------------------------------------

    private final AppleAppStoreClient apple = mock(AppleAppStoreClient.class);
    private final GooglePlayClient googlePlay = mock(GooglePlayClient.class);
    private final AppStoreMonitorModule module = new AppStoreMonitorModule(apple, googlePlay);
    private final ScanContext context = new ScanContext(UUID.randomUUID(), "example.com", List.of(), Map.of());

    @Test
    void storeSearchFailed_ruleIsUnevaluated_soThatStoresOpenFindingsSurvive() throws Exception {
        when(apple.fetchRaw(any())).thenThrow(new java.io.IOException("connect timed out"));
        when(googlePlay.fetchRaw(any())).thenReturn("<html></html>");
        when(googlePlay.parse(any())).thenReturn(List.of());

        ModuleResult result = module.execute(context);

        assertThat(UnevaluatedRules.from(result.rawMetadata())).containsExactly("BRAND_IMPERSONATING_APP_DETECTED");
        assertThat(result.rawMetadata()).containsEntry("failedStores", List.of("APPLE"));
    }

    @Test
    void bothSearchesAnswered_ruleIsEvaluated() throws Exception {
        when(apple.fetchRaw(any())).thenReturn("{}");
        when(apple.parse(any())).thenReturn(List.of());
        when(googlePlay.fetchRaw(any())).thenReturn("<html></html>");
        when(googlePlay.parse(any())).thenReturn(List.of());

        ModuleResult result = module.execute(context);

        assertThat(UnevaluatedRules.from(result.rawMetadata())).isEmpty();
    }
}
