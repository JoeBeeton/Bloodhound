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

    // --- maskSecrets: masks recognised credentials in place, keeps the rest of the text ---

    @Test
    void mask_textWithoutCredentials_unchanged() {
        String text = "curl -X 'GET' -H 'Accept: */*' 'https://app.example.com/version'";
        assertThat(SecretPatternScanner.maskSecrets(text)).isEqualTo(text);
        assertThat(SecretPatternScanner.maskSecrets(null)).isNull();
        assertThat(SecretPatternScanner.maskSecrets("")).isEmpty();
    }

    @Test
    void mask_authorizationHeader_bearerAndBasic_keepsScheme() {
        assertThat(SecretPatternScanner.maskSecrets("-H 'Authorization: Bearer abc.def.ghi'"))
                .isEqualTo("-H 'Authorization: Bearer " + "*".repeat(11) + "'");
        assertThat(SecretPatternScanner.maskSecrets("Authorization: Basic Zm9vOmJhcg=="))
                .isEqualTo("Authorization: Basic " + "*".repeat(12));
        assertThat(SecretPatternScanner.maskSecrets("proxy-authorization: notarealtoken"))
                .isEqualTo("proxy-authorization: " + "*".repeat(13));
        // A long credential keeps the first-4/last-4 preview the file scanner uses.
        assertThat(SecretPatternScanner.maskSecrets("Authorization: Bearer fixture0token0that0is0long0enough"))
                .isEqualTo("Authorization: Bearer fixt\u2026ough");
    }

    @Test
    void mask_authorizationWithoutValueOnItsLine_doesNotSwallowTheNextLine() {
        assertThat(SecretPatternScanner.maskSecrets("Authorization: Bearer\nnext line"))
                .isEqualTo("Authorization: ******\nnext line");
    }

    @Test
    void mask_cookieHeader_everyValueMasked_namesKept() {
        assertThat(SecretPatternScanner.maskSecrets("-H 'Cookie: theme=dark; session=abc123'"))
                .isEqualTo("-H 'Cookie: theme=****; session=******'");
    }

    @Test
    void mask_setCookieHeader_onlyTheCookieValue_attributesKept() {
        assertThat(SecretPatternScanner.maskSecrets("Set-Cookie: sid=abc123; Path=/; HttpOnly"))
                .isEqualTo("Set-Cookie: sid=******; Path=/; HttpOnly");
        // ZAP's cookie alerts put just "Set-Cookie: name" in evidence: nothing to mask.
        assertThat(SecretPatternScanner.maskSecrets("Set-Cookie: JSESSIONID")).isEqualTo("Set-Cookie: JSESSIONID");
    }

    @Test
    void mask_apiKeyHeaderAndCredentialQueryParameters() {
        assertThat(SecretPatternScanner.maskSecrets("-H 'X-API-Key: k-12345'")).isEqualTo("-H 'X-API-Key: *******'");
        assertThat(SecretPatternScanner.maskSecrets("https://app.example.com/cb?state=xyz&access_token=t0k3n&x=1"))
                .isEqualTo("https://app.example.com/cb?state=xyz&access_token=*****&x=1");
        assertThat(SecretPatternScanner.maskSecrets("/login?user=alice&password=hunter2"))
                .isEqualTo("/login?user=alice&password=*******");
    }

    @Test
    void mask_privateKeyBlock_bodyMasked_headerAndFooterKept() {
        String body = "MIIEfixturefixturefixturefixturefixture\nfixturefixturefixturefixtureAB==";
        String masked = SecretPatternScanner.maskSecrets(
                "key:\n-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY-----\ntrailer");
        assertThat(masked)
                .isEqualTo("key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\u2026AB==\n-----END RSA PRIVATE KEY-----\ntrailer");
    }

    @Test
    void mask_privateKeyBlockCutShort_maskedToTheEnd() {
        String masked = SecretPatternScanner.maskSecrets(
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFfixturefixturefixturefixturefixtureXYZ");
        assertThat(masked).isEqualTo("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF\u2026eXYZ");
    }

    @Test
    void mask_scanPatterns_onlyTheSecretPart() {
        // Same fixture shapes as the scan tests above.
        assertThat(SecretPatternScanner.maskSecrets("DATABASE_URL=postgres://appuser:hunter2verylongpassword@db.example.com/app"))
                .isEqualTo("DATABASE_URL=postgres://appuser:" + "*".repeat(23) + "@db.example.com/app");
        assertThat(SecretPatternScanner.maskSecrets("token in page: ghp_abcdefghijklmnopqrstuvwxyz0123456789AB end"))
                .isEqualTo("token in page: ghp_\u202689AB end");
        String fakeStripeWebhookSecret = "whsec_" + "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c";
        assertThat(SecretPatternScanner.maskSecrets("STRIPE_WEBHOOK_SECRET=\"" + fakeStripeWebhookSecret + "\""))
                .isEqualTo("STRIPE_WEBHOOK_SECRET=\"whse\u20265b4c\"");
    }

    @Test
    void mask_overlappingMatches_maskedOnce() {
        assertThat(SecretPatternScanner.maskSecrets("Authorization: token ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"))
                .isEqualTo("Authorization: token ghp_\u202689AB");
    }

    @Test
    void mask_doesNotChangeWhatScanReports() {
        // The HTTP-only shapes are for evidence masking; a file with only those is not a scan hit.
        assertThat(SecretPatternScanner.scan("Authorization: Bearer abc.def.ghi\nCookie: sid=abc123\n")).isEmpty();
    }
}
