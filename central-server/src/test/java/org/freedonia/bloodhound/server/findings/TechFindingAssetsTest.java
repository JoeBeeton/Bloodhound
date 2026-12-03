package org.freedonia.bloodhound.server.findings;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import org.freedonia.bloodhound.server.compound.AssetHostKey;
import org.junit.jupiter.api.Test;

class TechFindingAssetsTest {

    private static FindingPayload tech(String rule, String technology, String version) {
        return new FindingPayload(
                rule, "HIGH", "EXPOSURE", technology + " " + version, "d",
                TechFindingAssets.of("app.example.com", technology),
                Map.of("technology", technology, "version", version));
    }

    @Test
    void asset_isHostWithTechnologyLabel_andStillMapsBackToTheHost() {
        String asset = TechFindingAssets.of("app.example.com", "Microsoft ASP.NET");

        assertThat(asset).isEqualTo("app.example.com (Microsoft ASP.NET)");
        assertThat(AssetHostKey.host(asset)).isEqualTo("app.example.com");
    }

    @Test
    void uniqueKeys_leftUntouched() {
        List<FindingPayload> in = List.of(tech("TECH_KNOWN_CVE", "nginx", "1.20.0"), tech("TECH_KNOWN_CVE", "PHP", "7.4.3"));

        assertThat(TechFindingAssets.disambiguateVersions(in)).isEqualTo(in);
    }

    @Test
    void sameTechnologyTwice_versionAddedOnlyForThatRule() {
        List<FindingPayload> out = TechFindingAssets.disambiguateVersions(List.of(
                tech("TECH_EOL_SOFTWARE_DETECTED", "jQuery", "1.11.0"),
                tech("TECH_EOL_SOFTWARE_DETECTED", "jQuery", "1.12.4"),
                tech("TECH_EOL_APPROACHING", "jQuery", "3.4.1")));

        assertThat(out).extracting(FindingPayload::affectedAsset).containsExactly(
                "app.example.com (jQuery 1.11.0)", "app.example.com (jQuery 1.12.4)", "app.example.com (jQuery)");
    }

    @Test
    void collidingPayloadWithoutVersionEvidence_leftAlone_forTheReconcilerToReport() {
        FindingPayload bare = new FindingPayload(
                "TECH_KNOWN_CVE", "HIGH", "EXPOSURE", "t", "d", "app.example.com (nginx)", Map.of());

        assertThat(TechFindingAssets.disambiguateVersions(List.of(bare, bare))).containsExactly(bare, bare);
    }
}
