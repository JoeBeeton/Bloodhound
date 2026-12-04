package org.freedonia.bloodhound.worker.modules.tls;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.junit.jupiter.api.Test;

class TlsDecisionLogicTest {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final String KNOWN_ISSUER = "CN=R11,O=Let's Encrypt,C=US";

    private static List<String> ruleIds(List<RawFinding> findings) {
        return findings.stream().map(RawFinding::ruleId).toList();
    }

    /** Genuinely clean under every rule in this class, including the newer protocol/PFS/preload-list ones - the fixture behind the one true isEmpty() assertion. */
    private static TlsFetchResult healthy(Instant notAfter) {
        return new TlsFetchResult(
                notAfter, true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, null, null, null, null, false,
                "TLSv1.3", true, null);
    }

    @Test
    void healthyConfig_producesNoFindings() {
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW);
        assertThat(findings).isEmpty();
    }

    @Test
    void expiredCert_flaggedCritical() {
        TlsFetchResult r = healthy(NOW.minus(1, ChronoUnit.DAYS));
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_CERT_EXPIRED");
            assertThat(f.severity().name()).isEqualTo("CRITICAL");
        });
    }

    @Test
    void certExpiringWithin30Days_flaggedMedium() {
        TlsFetchResult r = healthy(NOW.plus(10, ChronoUnit.DAYS));
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).contains("TLS_CERT_EXPIRING_SOON");
    }

    @Test
    void certExpiringBeyond30Days_notFlagged() {
        TlsFetchResult r = healthy(NOW.plus(45, ChronoUnit.DAYS));
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).doesNotContain("TLS_CERT_EXPIRING_SOON");
    }

    @Test
    void untrustedChain_flagged() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), false, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).contains("TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN");
    }

    @Test
    void untrustedChain_evidenceCarriesIssuerAndCertificateNames() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), false, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", "CN=self-signed.example.com", null,
                List.of("self-signed.example.com"), null, null, null);
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN");
            assertThat(f.evidence())
                    .containsEntry("issuer", "CN=self-signed.example.com")
                    .containsEntry("certificateNames", List.of("self-signed.example.com"));
        });
    }

    @Test
    void untrustedChain_missingIssuerOrCertificateNames_fallsBackRatherThanThrowing() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), false, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", null);
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN");
            assertThat(f.evidence()).containsEntry("issuer", "unknown").containsEntry("certificateNames", List.of());
        });
    }

    /** Host in the asset, not just evidence: two hosts in one target must not dedupe into one finding. */
    @Test
    void tls1Supported_flaggedWithHostAndProtocolAsAffectedAsset() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", true, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER);
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_WEAK_PROTOCOL_SUPPORTED");
            assertThat(f.affectedAsset()).isEqualTo("example.com: TLSv1");
            assertThat(f.evidence()).containsEntry("hostname", "example.com").containsEntry("protocol", "TLSv1");
        });
    }

    @Test
    void tls11Supported_flaggedSeparatelyFromTls1() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", true, true, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER);
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        long weakProtocolFindings =
                findings.stream().filter(f -> f.ruleId().equals("TLS_WEAK_PROTOCOL_SUPPORTED")).count();
        assertThat(weakProtocolFindings).isEqualTo(2);
    }

    @Test
    void neitherLegacyProtocolSupported_notFlagged() {
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW);
        assertThat(ruleIds(findings)).doesNotContain("TLS_WEAK_PROTOCOL_SUPPORTED");
    }

    /** SSLv3 shares the same TLS_WEAK_PROTOCOL_SUPPORTED rule and "<host>: <protocol>" asset convention as TLSv1/TLSv1.1. */
    @Test
    void sslv3Supported_flaggedUnderTheSameLegacyProtocolRule() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, null, null, null, null, true, "SSLv3",
                false, null);
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_WEAK_PROTOCOL_SUPPORTED");
            assertThat(f.affectedAsset()).isEqualTo("example.com: SSLv3");
        });
    }

    /** SSLv3's own CBC-mode design flaw is POODLE itself - no separate probe needed, just a distinct, explicitly-named finding alongside the generic legacy-protocol one. */
    @Test
    void sslv3Supported_alsoFlaggedAsPoodleVulnerable() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, null, null, null, null, true, "SSLv3",
                false, null);
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(ruleIds(findings)).contains("TLS_WEAK_PROTOCOL_SUPPORTED", "TLS_POODLE_VULNERABLE");
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_POODLE_VULNERABLE");
            assertThat(f.severity().name()).isEqualTo("CRITICAL");
            assertThat(f.affectedAsset()).isEqualTo("example.com");
        });
    }

    @Test
    void sslv3NotSupported_notFlaggedAsPoodleVulnerable() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW)))
                .doesNotContain("TLS_POODLE_VULNERABLE");
    }

    @Test
    void tls13NotSupported_flaggedLow() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, null, null, null, null, false,
                "TLSv1.2", false, null);
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_1_3_NOT_SUPPORTED");
            assertThat(f.severity().name()).isEqualTo("LOW");
        });
    }

    @Test
    void tls13Supported_notFlagged() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW)))
                .doesNotContain("TLS_1_3_NOT_SUPPORTED");
    }

    /** RSA key exchange (no ECDHE/DHE) at TLS1.2 - the server's own choice from a client offering both. */
    @Test
    void nonPfsCipherAtTls12_flaggedNoForwardSecrecy() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_RSA_WITH_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, null, null, null, null, false,
                "TLSv1.2", false, null);
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_NO_FORWARD_SECRECY");
            assertThat(f.severity().name()).isEqualTo("MEDIUM");
            assertThat(f.evidence()).containsEntry("cipherSuite", "TLS_RSA_WITH_AES_128_GCM_SHA256");
        });
    }

    @Test
    void ecdheCipherAtTls12_notFlaggedNoForwardSecrecy() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, null, null, null, null, false,
                "TLSv1.2", false, null);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).doesNotContain("TLS_NO_FORWARD_SECRECY");
    }

    /** TLS1.3 cipher suite names never encode key exchange (every 1.3 suite is inherently forward-secret) - must not be judged by name alone. */
    @Test
    void tls13CipherNameWithNoKexMarker_notFlaggedNoForwardSecrecy() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW)))
                .doesNotContain("TLS_NO_FORWARD_SECRECY");
    }

    @Test
    void nullCipherSuite_notFlaggedNoForwardSecrecy() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, null, false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, "TLS_RSA_WITH_RC4_128_SHA", null, null, null,
                null, false, null, false, null);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).doesNotContain("TLS_NO_FORWARD_SECRECY");
    }

    @Test
    void weakCipher_flagged() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_RSA_WITH_RC4_128_SHA", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).contains("TLS_WEAK_CIPHER_SUITE");
    }

    @Test
    void strongCipher_notFlagged() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW)))
                .doesNotContain("TLS_WEAK_CIPHER_SUITE");
    }

    @Test
    void missingHsts_flagged() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true, null, KNOWN_ISSUER);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).contains("TLS_NO_HSTS");
    }

    @Test
    void hstsShortMaxAge_flaggedAsWeak() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=3600", KNOWN_ISSUER);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).contains("TLS_HSTS_SHORT_MAX_AGE");
    }

    @Test
    void hstsMissingIncludeSubDomains_flaggedAsWeakEvenWithLongMaxAge() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000", KNOWN_ISSUER);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).contains("TLS_HSTS_SHORT_MAX_AGE");
    }

    /** The gap zone: clears the 6-month bar (no TLS_HSTS_SHORT_MAX_AGE) but not preload's 1-year one. */
    @Test
    void hstsPreloadTokenWithSubYearMaxAge_flaggedPreloadNotEligible() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=15552000; includeSubDomains; preload", KNOWN_ISSUER);
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(ruleIds(findings)).contains("TLS_HSTS_PRELOAD_NOT_ELIGIBLE").doesNotContain("TLS_HSTS_SHORT_MAX_AGE");
    }

    @Test
    void hstsPreloadTokenWithoutIncludeSubDomains_flaggedPreloadNotEligibleEvenWithLongMaxAge() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=63072000; preload", KNOWN_ISSUER);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).contains("TLS_HSTS_PRELOAD_NOT_ELIGIBLE");
    }

    /** The real, live-verified github.com shape: exactly at the eligibility bar - correctly silent. */
    @Test
    void hstsPreloadTokenMeetingEligibilityBar_notFlagged() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubdomains; preload", KNOWN_ISSUER);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).doesNotContain("TLS_HSTS_PRELOAD_NOT_ELIGIBLE");
    }

    /** No preload token at all - never judged against the stricter bar, regardless of policy strength. */
    @Test
    void hstsWithoutPreloadToken_neverFlaggedPreloadNotEligible() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW)))
                .doesNotContain("TLS_HSTS_PRELOAD_NOT_ELIGIBLE");
        TlsFetchResult weak = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=3600", KNOWN_ISSUER);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", weak, NOW))).doesNotContain("TLS_HSTS_PRELOAD_NOT_ELIGIBLE");
    }

    /** Orthogonal to eligibility: the header's own values can clear the bar while the real list still says otherwise. */
    @Test
    void hstsPreloadTokenButRealListStatusUnknown_flaggedNotOnPreloadList() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains; preload", KNOWN_ISSUER, null, null, null, null, null, false,
                "TLSv1.3", true, "unknown");
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_HSTS_NOT_ON_PRELOAD_LIST");
            assertThat(f.evidence()).containsEntry("preloadListStatus", "unknown");
        });
        // Eligible by the header's own values - this is specifically the real-list-status gap, not an eligibility gap.
        assertThat(ruleIds(findings)).doesNotContain("TLS_HSTS_PRELOAD_NOT_ELIGIBLE");
    }

    @Test
    void hstsPreloadTokenAndActuallyPreloaded_notFlagged() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains; preload", KNOWN_ISSUER, null, null, null, null, null, false,
                "TLSv1.3", true, "preloaded");
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).doesNotContain("TLS_HSTS_NOT_ON_PRELOAD_LIST");
    }

    /** preloadListStatus is null whenever the lookup wasn't attempted/failed - silence, not a false "not on list" finding. */
    @Test
    void hstsPreloadTokenButStatusLookupUnavailable_notFlagged() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW)))
                .doesNotContain("TLS_HSTS_NOT_ON_PRELOAD_LIST");
    }

    @Test
    void httpsUnreachable_skipsHstsFindingsEntirely() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, false, null, KNOWN_ISSUER);
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(ruleIds(findings))
                .doesNotContain(
                        "TLS_NO_HSTS", "TLS_HSTS_SHORT_MAX_AGE", "TLS_HSTS_PRELOAD_NOT_ELIGIBLE",
                        "TLS_HSTS_NOT_ON_PRELOAD_LIST");
    }

    @Test
    void parseMaxAge_extractsValue() {
        assertThat(TlsDecisionLogic.parseMaxAge("max-age=15552000; includeSubDomains")).isEqualTo(15552000L);
    }

    @Test
    void parseMaxAge_missingValueDefaultsToZero() {
        assertThat(TlsDecisionLogic.parseMaxAge("includeSubDomains")).isEqualTo(0L);
    }

    @Test
    void knownIssuer_notFlagged() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW)))
                .doesNotContain("TLS_CT_UNEXPECTED_ISSUER");
    }

    @Test
    void unknownIssuer_flagged() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", "CN=Suspicious Issuer,O=Totally Legit CA,C=XX");
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_CT_UNEXPECTED_ISSUER");
            assertThat(f.severity().name()).isEqualTo("MEDIUM");
        });
    }

    @Test
    void nullIssuer_doesNotThrowOrFlag() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", null);
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", r, NOW))).doesNotContain("TLS_CT_UNEXPECTED_ISSUER");
    }

    @Test
    void isKnownIssuer_caseInsensitiveSubstringMatch() {
        assertThat(TlsDecisionLogic.isKnownIssuer("CN=R11,O=Let's Encrypt,C=US")).isTrue();
        assertThat(TlsDecisionLogic.isKnownIssuer("cn=e1,o=let's encrypt,c=us")).isTrue();
        assertThat(TlsDecisionLogic.isKnownIssuer("CN=some,O=DigiCert Inc,C=US")).isTrue();
        assertThat(TlsDecisionLogic.isKnownIssuer("CN=x,O=Totally Legit CA,C=XX")).isFalse();
    }

    /** The probe result is the check that actually fires in practice - see WeakCipherProbe. */
    @Test
    void weakSuiteAcceptedByProbe_flaggedEvenThoughOurOwnHandshakeWasStrong() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, "TLS_RSA_WITH_RC4_128_SHA");
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", r, NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_WEAK_CIPHER_SUITE");
            assertThat(f.evidence()).containsEntry("cipherSuite", "TLS_RSA_WITH_RC4_128_SHA");
        });
        assertThat(findings.stream().filter(f -> f.ruleId().equals("TLS_WEAK_CIPHER_SUITE")).count()).isEqualTo(1);
    }

    private static TlsFetchResult withCertNames(List<String> names) {
        return new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, names);
    }

    /** The live case: a cert for one name served on a sibling hostname. */
    @Test
    void certificateNotCoveringHostname_flaggedHigh() {
        List<RawFinding> findings = TlsDecisionLogic.decide(
                "svc-v1-0.prod.example.com", withCertNames(List.of("svc.prod.example.com")), NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_CERT_HOSTNAME_MISMATCH");
            assertThat(f.evidence()).containsEntry("certificateNames", List.of("svc.prod.example.com"));
        });
    }

    @Test
    void certificateCoveringHostnameExactlyOrByWildcard_notFlagged() {
        assertThat(ruleIds(TlsDecisionLogic.decide("www.example.com", withCertNames(List.of("example.com", "www.example.com")), NOW)))
                .doesNotContain("TLS_CERT_HOSTNAME_MISMATCH");
        assertThat(ruleIds(TlsDecisionLogic.decide("api.example.com", withCertNames(List.of("*.example.com")), NOW)))
                .doesNotContain("TLS_CERT_HOSTNAME_MISMATCH");
    }

    /** RFC 6125: a wildcard matches exactly one label, and never the bare parent. */
    @Test
    void wildcardMatchesOneLabelOnly() {
        assertThat(TlsDecisionLogic.certCovers("a.example.com", List.of("*.example.com"))).isTrue();
        assertThat(TlsDecisionLogic.certCovers("a.b.example.com", List.of("*.example.com"))).isFalse();
        assertThat(TlsDecisionLogic.certCovers("example.com", List.of("*.example.com"))).isFalse();
        assertThat(TlsDecisionLogic.certCovers("A.EXAMPLE.COM", List.of("*.example.com"))).isTrue();
    }

    /** No certificate names known (weak-suite-only path, or legacy result shape) - no verdict, no finding. */
    @Test
    void unknownCertificateNames_notFlagged() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", withCertNames(null), NOW)))
                .doesNotContain("TLS_CERT_HOSTNAME_MISMATCH");
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW)))
                .doesNotContain("TLS_CERT_HOSTNAME_MISMATCH");
    }

    private static TlsFetchResult withSignatureAndKey(String sigAlg, String keyAlg, Integer keyBits) {
        return new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, null, sigAlg, keyAlg, keyBits);
    }

    @Test
    void sha1SignedCertificate_flaggedHigh() {
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", withSignatureAndKey("SHA1withRSA", "RSA", 2048), NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_CERT_SIGNATURE_ALGORITHM_WEAK");
            assertThat(f.severity().name()).isEqualTo("HIGH");
            assertThat(f.evidence()).containsEntry("signatureAlgorithm", "SHA1withRSA");
        });
    }

    @Test
    void md5SignedCertificate_flaggedHigh() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", withSignatureAndKey("MD5withRSA", "RSA", 2048), NOW)))
                .contains("TLS_CERT_SIGNATURE_ALGORITHM_WEAK");
    }

    @Test
    void sha256SignedCertificate_notFlagged() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", withSignatureAndKey("SHA256withRSA", "RSA", 2048), NOW)))
                .doesNotContain("TLS_CERT_SIGNATURE_ALGORITHM_WEAK");
    }

    @Test
    void unknownSignatureAlgorithm_notFlagged() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW)))
                .doesNotContain("TLS_CERT_SIGNATURE_ALGORITHM_WEAK");
    }

    @Test
    void rsa1024BitKey_flaggedHigh() {
        List<RawFinding> findings = TlsDecisionLogic.decide("example.com", withSignatureAndKey("SHA256withRSA", "RSA", 1024), NOW);
        assertThat(findings).anySatisfy(f -> {
            assertThat(f.ruleId()).isEqualTo("TLS_CERT_KEY_TOO_SHORT");
            assertThat(f.severity().name()).isEqualTo("HIGH");
            assertThat(f.evidence()).containsEntry("publicKeyBits", 1024);
        });
    }

    @Test
    void rsa2048BitKey_notFlagged() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", withSignatureAndKey("SHA256withRSA", "RSA", 2048), NOW)))
                .doesNotContain("TLS_CERT_KEY_TOO_SHORT");
    }

    /** A 256-bit EC key is roughly as strong as a 3072-bit RSA key - the fixed bit-length floor only applies to RSA/DSA. */
    @Test
    void ecKeySmallBitLength_notFlaggedAsTooShort() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", withSignatureAndKey("SHA256withECDSA", "EC", 256), NOW)))
                .doesNotContain("TLS_CERT_KEY_TOO_SHORT");
    }

    @Test
    void unknownKeyInfo_notFlaggedAsTooShort() {
        assertThat(ruleIds(TlsDecisionLogic.decide("example.com", healthy(NOW.plus(200, ChronoUnit.DAYS)), NOW)))
                .doesNotContain("TLS_CERT_KEY_TOO_SHORT");
    }

    // ---- TLS_NO_POST_QUANTUM_KEY_EXCHANGE ----

    private static final String PQ_RULE = "TLS_NO_POST_QUANTUM_KEY_EXCHANGE";

    private static final PostQuantumKeyExchangeProbe.Result PQ_SUPPORTED = new PostQuantumKeyExchangeProbe.Result(
            PostQuantumKeyExchangeProbe.Status.SUPPORTED, "X25519MLKEM768", null, "HelloRetryRequest selected X25519MLKEM768");
    private static final PostQuantumKeyExchangeProbe.Result PQ_NOT_SUPPORTED = new PostQuantumKeyExchangeProbe.Result(
            PostQuantumKeyExchangeProbe.Status.NOT_SUPPORTED, null, "handshake_failure (40)", "server rejected every offered group");
    private static final PostQuantumKeyExchangeProbe.Result PQ_UNKNOWN =
            new PostQuantumKeyExchangeProbe.Result(PostQuantumKeyExchangeProbe.Status.UNKNOWN, null, null, "deadline exceeded");

    private static TlsFetchResult withPq(boolean tls13, PostQuantumKeyExchangeProbe.Result pq) {
        return new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, null, null, null, null, false,
                tls13 ? "TLSv1.3" : "TLSv1.2", tls13, null, pq, NO_CA_KEYS);
    }

    @Test
    void pq_tls13AndNotSupported_mediumFindingPerHostWithEvidence() {
        TlsDecisionLogic.Evaluation evaluation =
                TlsDecisionLogic.evaluate("www.example.com", withPq(true, PQ_NOT_SUPPORTED), NOW);
        RawFinding finding = evaluation.findings().stream()
                .filter(f -> f.ruleId().equals(PQ_RULE))
                .findFirst()
                .orElseThrow();
        assertThat(finding.severity().name()).isEqualTo("MEDIUM");
        assertThat(finding.affectedAsset()).isEqualTo("www.example.com");
        assertThat(finding.evidence())
                .containsEntry("groupsOffered", List.of("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"))
                .containsEntry("alertReceived", "handshake_failure (40)");
        assertThat(evaluation.unevaluatedRules()).isEmpty();
        assertThat(ruleIds(evaluation.findings())).containsOnlyOnce(PQ_RULE);
    }

    @Test
    void pq_notSupportedWithoutAnAlert_refusalFormIsTheEvidence() {
        PostQuantumKeyExchangeProbe.Result closed = new PostQuantumKeyExchangeProbe.Result(
                PostQuantumKeyExchangeProbe.Status.NOT_SUPPORTED, null, "connection closed without an alert", "refused twice");
        RawFinding finding = TlsDecisionLogic.evaluate("www.example.com", withPq(true, closed), NOW).findings().stream()
                .filter(f -> f.ruleId().equals(PQ_RULE))
                .findFirst()
                .orElseThrow();
        assertThat(finding.evidence()).containsEntry("alertReceived", "connection closed without an alert");
    }

    @Test
    void pq_tls13AndSupported_noFindingAndEvaluated_soAnOpenFindingResolves() {
        TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate("example.com", withPq(true, PQ_SUPPORTED), NOW);
        assertThat(evaluation.findings()).isEmpty();
        assertThat(evaluation.unevaluatedRules()).isEmpty();
    }

    @Test
    void pq_tls13AndUnknown_noFindingAndUnevaluated_soAnOpenFindingIsKept() {
        TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate("example.com", withPq(true, PQ_UNKNOWN), NOW);
        assertThat(ruleIds(evaluation.findings())).doesNotContain(PQ_RULE);
        assertThat(evaluation.unevaluatedRules()).containsExactly(PQ_RULE);
    }

    @Test
    void pq_tls13AndProbeNotRun_treatedAsUnknown() {
        TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate("example.com", withPq(true, null), NOW);
        assertThat(ruleIds(evaluation.findings())).doesNotContain(PQ_RULE);
        assertThat(evaluation.unevaluatedRules()).containsExactly(PQ_RULE);
    }

    @Test
    void pq_withoutTls13_neverAFindingAndNotUnevaluated_whateverTheProbeSaid() {
        for (PostQuantumKeyExchangeProbe.Result pq : java.util.Arrays.asList(PQ_SUPPORTED, PQ_NOT_SUPPORTED, PQ_UNKNOWN, null)) {
            TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate("example.com", withPq(false, pq), NOW);
            assertThat(ruleIds(evaluation.findings())).doesNotContain(PQ_RULE).contains("TLS_1_3_NOT_SUPPORTED");
            assertThat(evaluation.unevaluatedRules()).isEmpty();
        }
    }

    @Test
    void pq_decideMatchesEvaluateFindings() {
        TlsFetchResult r = withPq(true, PQ_NOT_SUPPORTED);
        assertThat(TlsDecisionLogic.decide("example.com", r, NOW))
                .isEqualTo(TlsDecisionLogic.evaluate("example.com", r, NOW).findings());
    }

    // ---- TLS_CERT_CHAIN_ECDSA_P256_CA ----

    private static final String P256_RULE = "TLS_CERT_CHAIN_ECDSA_P256_CA";
    private static final Instant DEADLINE = Instant.parse("2027-03-15T00:00:00Z");

    /** Evaluated, and no CA certificate in the path at all (a self-signed leaf). */
    private static final CaKeyInspector.Result NO_CA_KEYS = new CaKeyInspector.Result(List.of(), false);

    private static CaKeyInspector.CaCertificate ca(CaKeyInspector.Role role, String cn, String keyType, boolean p256) {
        return new CaKeyInspector.CaCertificate(role, cn, "AA:" + cn.length(), keyType, p256);
    }

    private static TlsFetchResult withCaKeys(CaKeyInspector.Result keys) {
        return new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, null, null, null, null, false,
                "TLSv1.3", true, null, PQ_SUPPORTED, keys);
    }

    private static final CaKeyInspector.Result P256_INTERMEDIATE = new CaKeyInspector.Result(
            List.of(
                    ca(CaKeyInspector.Role.INTERMEDIATE, "Example P256 Intermediate", "EC P-256", true),
                    ca(CaKeyInspector.Role.ROOT, "Example RSA Root", "RSA 4096", false)),
            true);

    private static RawFinding p256Finding(TlsDecisionLogic.Evaluation evaluation) {
        return evaluation.findings().stream().filter(f -> f.ruleId().equals(P256_RULE)).findFirst().orElseThrow();
    }

    @Test
    void p256Ca_dayBeforeDeadline_high_willStopBeingTrusted() {
        TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate(
                "www.example.com", withCaKeys(P256_INTERMEDIATE), DEADLINE.minus(1, ChronoUnit.DAYS));
        RawFinding finding = p256Finding(evaluation);
        assertThat(finding.severity().name()).isEqualTo("HIGH");
        assertThat(finding.category().name()).isEqualTo("TLS");
        assertThat(finding.affectedAsset()).isEqualTo("www.example.com");
        assertThat(finding.title()).contains("will stop being trusted by Chrome on 15 March 2027");
        assertThat(finding.description())
                .contains("will stop being trusted by Chrome on 15 March 2027")
                .contains("intermediate CA \"Example P256 Intermediate\"")
                .contains("Chrome Security Team's announcement of 3 December 2026");
        assertThat(evaluation.unevaluatedRules()).isEmpty();
        assertThat(ruleIds(evaluation.findings())).containsOnlyOnce(P256_RULE);
    }

    @Test
    void p256Ca_lastSecondBeforeDeadline_stillHigh() {
        RawFinding finding = p256Finding(TlsDecisionLogic.evaluate(
                "example.com", withCaKeys(P256_INTERMEDIATE), DEADLINE.minusSeconds(1)));
        assertThat(finding.severity().name()).isEqualTo("HIGH");
    }

    @Test
    void p256Ca_onDeadline_critical_noLongerTrusted() {
        RawFinding finding = p256Finding(TlsDecisionLogic.evaluate("example.com", withCaKeys(P256_INTERMEDIATE), DEADLINE));
        assertThat(finding.severity().name()).isEqualTo("CRITICAL");
        assertThat(finding.title()).contains("is no longer trusted by Chrome").doesNotContain("will stop");
        assertThat(finding.description()).contains("is no longer trusted by Chrome").doesNotContain("will stop");
    }

    @Test
    void p256Ca_evidence_listsOnlyMatchingCas_withRoleNameAndFingerprint() {
        CaKeyInspector.Result keys = new CaKeyInspector.Result(
                List.of(
                        ca(CaKeyInspector.Role.INTERMEDIATE, "Example P256 Intermediate", "EC P-256", true),
                        ca(CaKeyInspector.Role.INTERMEDIATE, "Example P384 Intermediate", "EC P-384", false),
                        ca(CaKeyInspector.Role.ROOT, "Example P256 Root", "EC P-256", true)),
                true);
        RawFinding finding = p256Finding(TlsDecisionLogic.evaluate("example.com", withCaKeys(keys), NOW));
        assertThat(finding.evidence())
                .containsEntry("chromeDistrustDate", "2027-03-15")
                .containsEntry("pathToTrustedRootBuilt", true)
                .containsEntry("caCertificates", List.of(
                        java.util.Map.of("role", "intermediate", "commonName", "Example P256 Intermediate",
                                "sha256Fingerprint", "AA:25"),
                        java.util.Map.of("role", "root", "commonName", "Example P256 Root",
                                "sha256Fingerprint", "AA:17")));
        assertThat(finding.description()).contains("intermediate CA \"Example P256 Intermediate\" and 1 more");
    }

    @Test
    void p256Ca_evidenceListIsCapped() {
        List<CaKeyInspector.CaCertificate> many = new java.util.ArrayList<>();
        for (int i = 0; i < 14; i++) {
            many.add(ca(CaKeyInspector.Role.INTERMEDIATE, "Example CA " + i, "EC P-256", true));
        }
        RawFinding finding = p256Finding(TlsDecisionLogic.evaluate(
                "example.com", withCaKeys(new CaKeyInspector.Result(many, false)), NOW));
        assertThat((List<?>) finding.evidence().get("caCertificates")).hasSize(TlsDecisionLogic.MAX_P256_CA_EVIDENCE_ENTRIES);
        assertThat(finding.evidence()).containsEntry("pathToTrustedRootBuilt", false);
    }

    @Test
    void p256Ca_hostileNameReachesTitleAndDescriptionOnlySanitised() {
        CaKeyInspector.Result keys = new CaKeyInspector.Result(
                List.of(ca(CaKeyInspector.Role.INTERMEDIATE, "Evil\r\n<img src=x>\u0000CA" + "x".repeat(400), "EC P-256", true)),
                true);
        RawFinding finding = p256Finding(TlsDecisionLogic.evaluate("example.com", withCaKeys(keys), NOW));
        String name = (String) ((java.util.Map<?, ?>) ((List<?>) finding.evidence().get("caCertificates")).get(0)).get("commonName");
        assertThat(name).startsWith("Evil <img src=x> CAxxx").hasSize(CaKeyInspector.MAX_COMMON_NAME_CHARS);
        assertThat(finding.title() + finding.description()).doesNotContain("\r").doesNotContain("\n").doesNotContain("\u0000");
    }

    @Test
    void noP256Ca_evaluatedWithoutFinding_soAnOpenFindingResolves() {
        CaKeyInspector.Result keys = new CaKeyInspector.Result(
                List.of(ca(CaKeyInspector.Role.INTERMEDIATE, "Example RSA Intermediate", "RSA 2048", false)), true);
        TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate("example.com", withCaKeys(keys), NOW);
        assertThat(evaluation.findings()).isEmpty();
        assertThat(evaluation.unevaluatedRules()).isEmpty();

        TlsDecisionLogic.Evaluation selfSigned = TlsDecisionLogic.evaluate("example.com", withCaKeys(NO_CA_KEYS), NOW);
        assertThat(ruleIds(selfSigned.findings())).doesNotContain(P256_RULE);
        assertThat(selfSigned.unevaluatedRules()).isEmpty();
    }

    @Test
    void chainNotInspected_unevaluatedAndNoFinding() {
        TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate("example.com", withCaKeys(null), NOW);
        assertThat(ruleIds(evaluation.findings())).doesNotContain(P256_RULE);
        assertThat(evaluation.unevaluatedRules()).containsExactly(P256_RULE);
    }

    @Test
    void weakSuiteOnlyPath_noChain_unevaluated() {
        TlsFetchResult weakOnly = new TlsFetchResult(
                null, true, null, false, false, true, null, null, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", null, null, null,
                null, false, null, false, null, null, null);
        TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate("example.com", weakOnly, NOW);
        assertThat(ruleIds(evaluation.findings())).doesNotContain(P256_RULE).contains("TLS_WEAK_CIPHER_SUITE");
        assertThat(evaluation.unevaluatedRules()).containsExactly(P256_RULE);
    }

    @Test
    void p256AndPostQuantumBothUnevaluated_bothListed() {
        TlsFetchResult r = new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), true, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, null, null, null, null, false,
                "TLSv1.3", true, null, PQ_UNKNOWN, null);
        assertThat(TlsDecisionLogic.evaluate("example.com", r, NOW).unevaluatedRules())
                .containsExactlyInAnyOrder(P256_RULE, PQ_RULE);
    }

    // ---- TLS_CERT_CHAIN_INCOMPLETE vs TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN ----

    private static final String INCOMPLETE_RULE = "TLS_CERT_CHAIN_INCOMPLETE";
    private static final String UNTRUSTED_RULE = "TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN";

    private static TlsFetchResult withChain(boolean chainTrusted, ChainCompleter.Result completion) {
        return new TlsFetchResult(
                NOW.plus(200, ChronoUnit.DAYS), chainTrusted, "TLS_AES_128_GCM_SHA256", false, false, true,
                "max-age=31536000; includeSubDomains", KNOWN_ISSUER, null, List.of("www.example.com"), null, null, null,
                false, "TLSv1.3", true, null, PQ_SUPPORTED, NO_CA_KEYS, completion);
    }

    private static ChainCompleter.Result completion(ChainCompleter.Outcome outcome) {
        boolean completed = outcome == ChainCompleter.Outcome.COMPLETED;
        return new ChainCompleter.Result(
                outcome,
                "CN=Example Issuing CA,O=Example Trust",
                1,
                completed ? List.of(ca(CaKeyInspector.Role.INTERMEDIATE, "Example Issuing CA", "RSA 2048", false)) : List.of(),
                completed ? ca(CaKeyInspector.Role.ROOT, "Example Root CA", "RSA 4096", false) : null,
                List.of(),
                "scripted");
    }

    private static RawFinding only(TlsDecisionLogic.Evaluation evaluation, String ruleId) {
        return evaluation.findings().stream().filter(f -> f.ruleId().equals(ruleId)).findFirst().orElseThrow();
    }

    @Test
    void incompleteChain_firesMedium_andSuppressesTheUntrustedRule() {
        TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate(
                "www.example.com", withChain(false, completion(ChainCompleter.Outcome.COMPLETED)), NOW);

        assertThat(ruleIds(evaluation.findings())).containsOnlyOnce(INCOMPLETE_RULE).doesNotContain(UNTRUSTED_RULE);
        assertThat(evaluation.unevaluatedRules()).isEmpty();
        RawFinding finding = only(evaluation, INCOMPLETE_RULE);
        assertThat(finding.severity().name()).isEqualTo("MEDIUM");
        assertThat(finding.category().name()).isEqualTo("TLS");
        assertThat(finding.affectedAsset()).isEqualTo("www.example.com");
        assertThat(finding.title()).contains("does not send the intermediate certificate");
        assertThat(finding.description())
                .contains("valid and publicly trusted")
                .contains("it sends 1 certificate and leaves out the intermediate certificate \"Example Issuing CA\"")
                .contains("\"Example Root CA\"")
                .contains("Chrome")
                .contains("API clients")
                .contains("full chain")
                .doesNotContain("self-signed")
                .doesNotContain("untrusted");
    }

    @Test
    void incompleteChain_evidence() {
        RawFinding finding = only(TlsDecisionLogic.evaluate(
                "www.example.com", withChain(false, completion(ChainCompleter.Outcome.COMPLETED)), NOW), INCOMPLETE_RULE);
        assertThat(finding.evidence())
                .containsEntry("missingIssuer", "CN=Example Issuing CA,O=Example Trust")
                .containsEntry("servedCertificateCount", 1)
                .containsEntry("fetchedIntermediates", List.of(java.util.Map.of(
                        "commonName", "Example Issuing CA", "sha256Fingerprint", "AA:18")))
                .containsEntry("root", java.util.Map.of("commonName", "Example Root CA", "sha256Fingerprint", "AA:15"))
                .containsOnlyKeys("missingIssuer", "servedCertificateCount", "fetchedIntermediates", "root");
    }

    @Test
    void incompleteChain_hostileNamesOnlySanitised() {
        String hostile = "Evil\r\n<img src=x>\u0000CA" + "x".repeat(400);
        ChainCompleter.Result c = new ChainCompleter.Result(
                ChainCompleter.Outcome.COMPLETED,
                "CN=" + hostile,
                1,
                List.of(ca(CaKeyInspector.Role.INTERMEDIATE, hostile, "RSA 2048", false)),
                ca(CaKeyInspector.Role.ROOT, hostile, "RSA 2048", false),
                List.of(),
                "scripted");
        RawFinding finding = only(TlsDecisionLogic.evaluate("www.example.com", withChain(false, c), NOW), INCOMPLETE_RULE);
        String everything = finding.title() + finding.description() + finding.evidence();
        assertThat(everything).doesNotContain("\r").doesNotContain("\n").doesNotContain("\u0000");
        assertThat((String) finding.evidence().get("missingIssuer")).hasSizeLessThanOrEqualTo(256).endsWith("...");
    }

    @Test
    void twoFetchedIntermediates_describedAsSuch() {
        ChainCompleter.Result c = new ChainCompleter.Result(
                ChainCompleter.Outcome.COMPLETED, "CN=Example Issuing CA", 1,
                List.of(ca(CaKeyInspector.Role.INTERMEDIATE, "Example Issuing CA", "RSA 2048", false),
                        ca(CaKeyInspector.Role.INTERMEDIATE, "Example Intermediate CA", "RSA 2048", false)),
                ca(CaKeyInspector.Role.ROOT, "Example Root CA", "RSA 4096", false), List.of(), "scripted");
        RawFinding finding = only(TlsDecisionLogic.evaluate("www.example.com", withChain(false, c), NOW), INCOMPLETE_RULE);
        assertThat(finding.description()).contains("leaves out 2 intermediate certificates");
        assertThat((List<?>) finding.evidence().get("fetchedIntermediates")).hasSize(2);
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(
            value = ChainCompleter.Outcome.class, names = {"PATH_BUILT", "SELF_ISSUED", "NO_CA_ISSUERS_URL", "NOT_COMPLETED"})
    void definiteNotIncomplete_untrustedRuleFiresHigh_incompleteEvaluated(ChainCompleter.Outcome outcome) {
        TlsDecisionLogic.Evaluation evaluation =
                TlsDecisionLogic.evaluate("www.example.com", withChain(false, completion(outcome)), NOW);

        assertThat(ruleIds(evaluation.findings())).containsOnlyOnce(UNTRUSTED_RULE).doesNotContain(INCOMPLETE_RULE);
        assertThat(evaluation.unevaluatedRules()).doesNotContain(INCOMPLETE_RULE);
        RawFinding finding = only(evaluation, UNTRUSTED_RULE);
        assertThat(finding.severity().name()).isEqualTo("HIGH");
        assertThat(finding.evidence())
                .containsEntry("issuer", KNOWN_ISSUER)
                .containsEntry("missingIntermediateCheck", outcome.label());
    }

    /** Unknown which of the two it is: the HIGH rule (true as served) fires; an open incomplete-chain finding is kept. */
    @Test
    void fetchFailed_untrustedFires_incompleteUnevaluated() {
        TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate(
                "www.example.com", withChain(false, completion(ChainCompleter.Outcome.FETCH_FAILED)), NOW);

        assertThat(ruleIds(evaluation.findings())).contains(UNTRUSTED_RULE).doesNotContain(INCOMPLETE_RULE);
        assertThat(evaluation.unevaluatedRules()).containsExactly(INCOMPLETE_RULE);
        assertThat(only(evaluation, UNTRUSTED_RULE).evidence())
                .containsEntry("missingIntermediateCheck", "missing intermediate could not be fetched");
    }

    @Test
    void completionNotRun_untrustedFires_incompleteUnevaluated() {
        TlsDecisionLogic.Evaluation evaluation =
                TlsDecisionLogic.evaluate("www.example.com", withChain(false, null), NOW);
        assertThat(ruleIds(evaluation.findings())).contains(UNTRUSTED_RULE).doesNotContain(INCOMPLETE_RULE);
        assertThat(evaluation.unevaluatedRules()).containsExactly(INCOMPLETE_RULE);
        assertThat(only(evaluation, UNTRUSTED_RULE).evidence()).containsEntry("missingIntermediateCheck", "not checked");
    }

    @Test
    void trustedChain_neitherRule_bothEvaluated() {
        TlsDecisionLogic.Evaluation evaluation = TlsDecisionLogic.evaluate("www.example.com", withChain(true, null), NOW);
        assertThat(ruleIds(evaluation.findings())).doesNotContain(UNTRUSTED_RULE, INCOMPLETE_RULE);
        assertThat(evaluation.unevaluatedRules()).isEmpty();
    }

    @Test
    void neverBothRulesInOneEvaluation() {
        for (ChainCompleter.Outcome outcome : ChainCompleter.Outcome.values()) {
            List<String> ids = ruleIds(TlsDecisionLogic.evaluate(
                    "www.example.com", withChain(false, completion(outcome)), NOW).findings());
            assertThat(ids.contains(UNTRUSTED_RULE) ^ ids.contains(INCOMPLETE_RULE)).as(outcome.name()).isTrue();
        }
    }

    @Test
    void fetchFailedHost_listedUnderUnevaluatedRulesByHost() {
        TlsAnalysisModule.HostEvaluation failed = new TlsAnalysisModule.HostEvaluation(
                "www.example.com",
                TlsDecisionLogic.evaluate("www.example.com", withChain(false, completion(ChainCompleter.Outcome.FETCH_FAILED)), NOW),
                null);
        TlsAnalysisModule.HostEvaluation fine = new TlsAnalysisModule.HostEvaluation(
                "api.example.com",
                TlsDecisionLogic.evaluate("api.example.com", withChain(false, completion(ChainCompleter.Outcome.COMPLETED)), NOW),
                null);
        java.util.Map<String, Object> metadata = TlsAnalysisModule.metadata(
                List.of(failed, fine), List.of("www.example.com", "api.example.com"), 2);
        assertThat(metadata.get(org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules.BY_HOST_METADATA_KEY))
                .isEqualTo(java.util.Map.of("www.example.com", List.of(INCOMPLETE_RULE)));
    }
}
