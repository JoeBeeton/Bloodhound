package org.freedonia.bloodhound.worker.modules.zap;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ZapAlertGroupingTest {

    private static final Path V129 =
            Path.of("../central-server/src/main/resources/db/migration/V129__zap_site_wide_alerts_per_host.sql");

    @Test
    void unknownPlugins_defaultToPerUrl() {
        assertThat(ZapAlertGrouping.modeFor("40018")).isEqualTo(ZapAlertGrouping.Mode.PER_URL);
        assertThat(ZapAlertGrouping.modeFor("99999")).isEqualTo(ZapAlertGrouping.Mode.PER_URL);
        assertThat(ZapAlertGrouping.modeFor(null)).isEqualTo(ZapAlertGrouping.Mode.PER_URL);
    }

    @Test
    void noPluginIsBothSiteWideAndPerCookie() {
        assertThat(ZapAlertGrouping.SITE_WIDE).doesNotContainAnyElementsOf(ZapAlertGrouping.PER_COOKIE);
    }

    /**
     * V129 rewrites existing open findings of exactly the site-wide plugins to the per-host asset.
     * A plugin added here but not there churns its rows once; one in the migration but not here
     * would be rewritten to a host asset the mapper never reproduces.
     */
    @Test
    void migrationRewritesExactlyTheSiteWidePlugins() throws IOException {
        Matcher m = Pattern.compile("'ZAP_ALERT_(\\d+)'").matcher(Files.readString(V129));
        Set<String> migrated = new TreeSet<>();
        while (m.find()) {
            migrated.add(m.group(1));
        }
        assertThat(migrated).isEqualTo(new TreeSet<>(ZapAlertGrouping.SITE_WIDE));
    }

    /**
     * The migration derives the host with a POSIX regex, the mapper with java.net.URI. For every
     * URL shape ZAP reports for a scanned host they must agree, or a migrated row would never be
     * reproduced and would resolve anyway. (Shapes they disagree on - userinfo, IPv6 - are left
     * alone by the migration's host = scan_scope guard.)
     */
    @ParameterizedTest
    @ValueSource(strings = {
        "https://app.example.com/",
        "https://app.example.com",
        "http://App.Example.com:8080/a/b?c=d",
        "https://app.example.com?x=1",
        "https://app.example.com#frag",
        "HTTPS://app.example.com/x",
    })
    void migrationHostRegex_agreesWithTheMapper(String url) throws IOException {
        Matcher sqlPattern = Pattern.compile("substring\\(f\\.affected_asset from '([^']+)'\\)").matcher(Files.readString(V129));
        assertThat(sqlPattern.find()).as("V129's host expression").isTrue();
        Matcher sql = Pattern.compile(sqlPattern.group(1)).matcher(url);
        assertThat(sql.find()).isTrue();

        assertThat(sql.group(1).toLowerCase(Locale.ROOT)).isEqualTo(ZapAlertMapper.hostOf(url));
    }
}
