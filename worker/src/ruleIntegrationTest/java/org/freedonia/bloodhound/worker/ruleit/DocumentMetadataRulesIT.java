package org.freedonia.bloodhound.worker.ruleit;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.TimeUnit;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.scanmodule.ModuleResult;
import org.freedonia.bloodhound.worker.modules.documents.DocumentMetadataModule;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.ExtendWith;

@ExtendWith(RuleFixture.class)
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class DocumentMetadataRulesIT {

    @Test
    void linkedPdfLeaksAHomePathAndAnAuthor() throws Exception {
        ModuleResult result = ScanSupport.run(new DocumentMetadataModule(), FixtureHosts.DOCS);
        ScanSupport.assertRules(
                result, "EXPOSURE_DOCUMENT_METADATA_PATH_LEAK", "EXPOSURE_DOCUMENT_METADATA_AUTHOR_INFO");
        assertThat(result.findings())
                .filteredOn(finding -> finding.ruleId().startsWith("EXPOSURE_DOCUMENT_METADATA_"))
                .extracting(RawFinding::affectedAsset)
                .allMatch(asset -> asset.equals("https://" + FixtureHosts.DOCS + "/files/report.pdf"));
    }

    /**
     * DOCS_REDIRECT sends every path to DOCS. The homepage fetch used to follow that redirect and
     * harvest DOCS's report.pdf link, resolve it against this host, follow the download redirect
     * too, and report DOCS's document as {@code https://docs-redirect.bh.test/files/report.pdf}.
     */
    @Test
    void hostThatOnlyRedirectsElsewhere_contributesNoDocuments() throws Exception {
        ModuleResult result = ScanSupport.run(new DocumentMetadataModule(), FixtureHosts.DOCS_REDIRECT);
        assertThat(result.findings()).isEmpty();
        assertThat(result.rawMetadata()).extractingByKey("hostsCovered").asInstanceOf(InstanceOfAssertFactories.LIST).containsExactly(FixtureHosts.DOCS_REDIRECT);
    }
}
