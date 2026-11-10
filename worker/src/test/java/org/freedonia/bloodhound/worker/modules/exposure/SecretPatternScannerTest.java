package org.freedonia.bloodhound.worker.modules.exposure;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class SecretPatternScannerTest {

    @Test
    void nullOrBlankBody_noMatches() {
        assertThat(SecretPatternScanner.scan(null)).isEmpty();
        assertThat(SecretPatternScanner.scan("")).isEmpty();
        assertThat(SecretPatternScanner.scan("   ")).isEmpty();
    }

    @Test
    void plainConfig_noSecretShapedValues_noMatches() {
        String body = "APP_NAME=widgets\nAPP_ENV=production\nDEBUG=false\n";
        assertThat(SecretPatternScanner.scan(body)).isEmpty();
    }

    @Test
    void awsAccessKeyId_matched() {
        String body = "aws_access_key_id = AKIAABCDEFGHIJKLMNOP\naws_region = us-east-1\n";
        List<SecretPatternScanner.Match> matches = SecretPatternScanner.scan(body);
        assertThat(matches).extracting(SecretPatternScanner.Match::patternName).contains("AWS Access Key ID");
    }

    @Test
    void awsSecretAccessKey_matched() {
        String body = "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n";
        List<SecretPatternScanner.Match> matches = SecretPatternScanner.scan(body);
        assertThat(matches).extracting(SecretPatternScanner.Match::patternName).contains("AWS Secret Access Key");
    }

    @Test
    void privateKeyBlockHeader_matched() {
        String body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\n";
        List<SecretPatternScanner.Match> matches = SecretPatternScanner.scan(body);
        assertThat(matches).extracting(SecretPatternScanner.Match::patternName).contains("Private Key Block");
    }

    @Test
    void slackWebhookUrl_matched() {
        // Deliberately NOT shaped like a real Slack webhook's three slash-separated
        // T.../B.../token segments (a prior fixture using that exact shape tripped
        // GitHub's push-protection secret scanner despite being fake) - a single long
        // alphanumeric run after /services/ is enough to exercise this scanner's own
        // (much looser) pattern without looking like a real credential to anyone else's.
        String body = "SLACK_WEBHOOK=https://hooks.slack.com/services/notarealwebhooksecretplaceholder\n";
        List<SecretPatternScanner.Match> matches = SecretPatternScanner.scan(body);
        assertThat(matches).extracting(SecretPatternScanner.Match::patternName).contains("Slack Webhook URL");
    }

    @Test
    void githubToken_matched() {
        String body = "GH_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789AB\n";
        List<SecretPatternScanner.Match> matches = SecretPatternScanner.scan(body);
        assertThat(matches).extracting(SecretPatternScanner.Match::patternName).contains("GitHub Token");
    }

    @Test
    void credentialEmbeddedUrl_matched() {
        String body = "DATABASE_URL=postgres://appuser:hunter2verylongpassword@db.internal.example.com:5432/app\n";
        List<SecretPatternScanner.Match> matches = SecretPatternScanner.scan(body);
        assertThat(matches).extracting(SecretPatternScanner.Match::patternName).contains("Credential-Embedded URL");
    }

    @Test
    void genericSecretAssignment_matched() {
        // Split across two literals - not a real secret, but GitHub's own Stripe-partner-validated
        // scanner matches "whsec_..." on shape alone and flagged this as a live leak when it
        // appeared as one contiguous literal (see repo secret-scanning alert #1). Concatenating
        // keeps this test's own regex match intact (it runs against the fully-assembled runtime
        // string) while no single source literal carries the recognizable prefix+body anymore.
        String fakeStripeWebhookSecret = "whsec_" + "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c";
        String body = "STRIPE_WEBHOOK_SECRET=\"" + fakeStripeWebhookSecret + "\"\n";
        List<SecretPatternScanner.Match> matches = SecretPatternScanner.scan(body);
        assertThat(matches).extracting(SecretPatternScanner.Match::patternName)
                .contains("Generic High-Entropy Secret Assignment");
    }

    @Test
    void redactedPreview_neverContainsFullMatchedValue() {
        String secret = "AKIAABCDEFGHIJKLMNOP";
        String body = "aws_access_key_id = " + secret + "\n";
        List<SecretPatternScanner.Match> matches = SecretPatternScanner.scan(body);
        assertThat(matches).isNotEmpty();
        for (SecretPatternScanner.Match m : matches) {
            assertThat(m.redactedPreview()).doesNotContain(secret);
        }
    }

    @Test
    void duplicatePatternType_onlyReportedOnce() {
        String body = "AKIAABCDEFGHIJKLMNOP and also AKIAZZZZZZZZZZZZZZZZ appear twice\n";
        List<SecretPatternScanner.Match> matches = SecretPatternScanner.scan(body);
        long awsKeyMatches =
                matches.stream().filter(m -> m.patternName().equals("AWS Access Key ID")).count();
        assertThat(awsKeyMatches).isEqualTo(1);
    }

    @Test
    void multiplePatternTypesInOneFile_allReported() {
        String body = "aws_access_key_id = AKIAABCDEFGHIJKLMNOP\n"
                + "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n";
        List<SecretPatternScanner.Match> matches = SecretPatternScanner.scan(body);
        assertThat(matches).extracting(SecretPatternScanner.Match::patternName)
                .contains("AWS Access Key ID", "Private Key Block");
    }

    // ---- Regex time bounds. A security review measured the Credential-Embedded URL pattern at
    // 27 seconds on 64 KB of the letter "a", growing with the square of the length, in a call
    // that cannot be interrupted; bodies of up to 1 MB reach this scanner.

    private static long millisToScan(String body) {
        long start = System.nanoTime();
        SecretPatternScanner.scan(body);
        return (System.nanoTime() - start) / 1_000_000;
    }

    @Test
    void adversarialBody_64KbOfTheLetterA_completesInMilliseconds() {
        SecretPatternScanner.scan("warm-up postgres://u:p@h");

        assertThat(millisToScan("a".repeat(64 * 1024))).isLessThan(500);
    }

    @Test
    void adversarialBody_atTheOneMegabyteCap_inSeveralShapes_staysFast() {
        SecretPatternScanner.scan("warm-up postgres://u:p@h");
        int cap = 1_000_000;

        // Every pattern in the scanner runs over each of these; none may be super-linear.
        assertThat(millisToScan("a".repeat(cap))).isLessThan(2_000);
        assertThat(millisToScan("a+.-0".repeat(cap / 5))).isLessThan(2_000);
        assertThat(millisToScan("a://".repeat(cap / 4))).isLessThan(2_000);
        assertThat(millisToScan("a://b:".repeat(cap / 6))).isLessThan(2_000);
        assertThat(millisToScan("x://u:" + "p".repeat(cap))).isLessThan(2_000);
        assertThat(millisToScan("token = '" + "A".repeat(cap))).isLessThan(2_000);
        assertThat(millisToScan(("secret" + " ".repeat(94)).repeat(cap / 100))).isLessThan(2_000);
        assertThat(millisToScan("aws_secret_access_key".repeat(cap / 21))).isLessThan(2_000);
    }

    @Test
    void credentialUrl_stillMatched_forEveryCommonScheme_afterBoundingTheSchemeLength() {
        for (String scheme : List.of("postgres", "postgresql", "mysql", "mongodb", "mongodb+srv", "redis", "rediss",
                "amqp", "amqps", "https", "http", "ftp", "sftp", "smtp", "ldap", "jdbc-secretsmanager")) {
            String body = "URL=" + scheme + "://appuser:hunter2verylongpassword@db.internal.example.com:5432/app\n";
            assertThat(SecretPatternScanner.scan(body))
                    .as(scheme)
                    .extracting(SecretPatternScanner.Match::patternName)
                    .contains("Credential-Embedded URL");
        }
    }

    @Test
    void credentialUrl_stillMatched_whenPrecededByALongRunOfSchemeCharacters() {
        // The bound is on how far back from "://" a match may START, not on what precedes it:
        // a minified blob running straight into the URL is still a finding.
        String body = "x".repeat(5_000) + "postgres://appuser:hunter2verylongpassword@db.internal.example.com/app";

        assertThat(SecretPatternScanner.scan(body))
                .extracting(SecretPatternScanner.Match::patternName)
                .contains("Credential-Embedded URL");
    }

    @Test
    void urlWithoutEmbeddedCredentials_stillNotMatched() {
        assertThat(SecretPatternScanner.scan("see https://example.com/docs and mailto:someone@example.com"))
                .extracting(SecretPatternScanner.Match::patternName)
                .doesNotContain("Credential-Embedded URL");
    }
}
