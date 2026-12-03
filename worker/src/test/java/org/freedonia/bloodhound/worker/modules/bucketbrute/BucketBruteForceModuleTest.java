package org.freedonia.bloodhound.worker.modules.bucketbrute;

import static org.assertj.core.api.Assertions.assertThat;

import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.worker.modules.subdomain.CloudBucketDecisionLogic.Provider;
import org.junit.jupiter.api.Test;

class BucketBruteForceModuleTest {

    /**
     * The same guessed name can be public on two providers at once. With the bare candidate name
     * as the asset, both findings shared one (rule, asset) key and central-server kept only one.
     */
    @Test
    void sameNamePublicOnTwoProviders_twoDistinctAssets() {
        RawFinding s3 = BucketBruteForceModule.publicBucketFinding(
                "example-backups", Provider.AWS_S3, "https://example-backups.s3.amazonaws.com/");
        RawFinding gcs = BucketBruteForceModule.publicBucketFinding(
                "example-backups", Provider.GCS, "https://storage.googleapis.com/example-backups/");

        assertThat(s3.affectedAsset()).isEqualTo("example-backups (AWS_S3)");
        assertThat(gcs.affectedAsset()).isEqualTo("example-backups (GCS)");
        assertThat(s3.ruleId()).isEqualTo(gcs.ruleId()).isEqualTo("EXPOSURE_CLOUD_BUCKET_BRUTEFORCE_DISCOVERED_PUBLIC");
        assertThat(s3.evidence()).containsEntry("provider", "AWS_S3").containsEntry("candidateName", "example-backups");
    }

    @Test
    void azureCandidate_keepsAccountAndContainerInTheAsset() {
        RawFinding azure = BucketBruteForceModule.publicBucketFinding(
                "examplestore/backups", Provider.AZURE_BLOB, "https://examplestore.blob.core.windows.net/backups");

        assertThat(azure.affectedAsset()).isEqualTo("examplestore/backups (AZURE_BLOB)");
    }
}
