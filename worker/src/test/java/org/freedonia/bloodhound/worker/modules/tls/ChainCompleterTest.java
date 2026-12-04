package org.freedonia.bloodhound.worker.modules.tls;

import static org.assertj.core.api.Assertions.assertThat;

import java.security.KeyPair;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * ChainCompleter against certificates built in the test and an in-memory issuer source - no
 * network. The real fetcher is exercised against a loopback server in AiaIssuerFetcherTest.
 */
class ChainCompleterTest {

    private static final String ROOT_DN = "CN=Example Root CA, O=Example Trust";
    private static final String MID_DN = "CN=Example Intermediate CA, O=Example Trust";
    private static final String SUB_DN = "CN=Example Issuing CA, O=Example Trust";
    private static final String LEAF_URL = "http://crt.example.test/issuing.crt";
    private static final String SUB_URL = "http://crt.example.test/intermediate.crt";
    private static final String MID_URL = "http://crt.example.test/root.crt";

    private static KeyPair rootKey;
    private static KeyPair midKey;
    private static KeyPair subKey;
    private static KeyPair leafKey;
    private static X509Certificate root;
    /** root -> mid; mid's own AIA points at MID_URL. */
    private static X509Certificate mid;
    /** mid -> sub; sub's AIA points at SUB_URL. */
    private static X509Certificate sub;
    /** sub -> leaf; leaf's AIA points at LEAF_URL. */
    private static X509Certificate leafUnderSub;
    /** mid -> leaf directly. */
    private static X509Certificate leafUnderMid;
    private static X509TrustManager trustManager;
    private static Set<TrustAnchor> anchors;

    @BeforeAll
    static void buildPki() throws Exception {
        rootKey = TestCertificates.rsa();
        midKey = TestCertificates.rsa();
        subKey = TestCertificates.rsa();
        leafKey = TestCertificates.rsa();
        root = TestCertificates.certificate(ROOT_DN, ROOT_DN, rootKey.getPublic(), rootKey.getPrivate(), true, 3, List.of());
        mid = TestCertificates.certificate(MID_DN, ROOT_DN, midKey.getPublic(), rootKey.getPrivate(), true, 2, List.of(MID_URL));
        sub = TestCertificates.certificate(SUB_DN, MID_DN, subKey.getPublic(), midKey.getPrivate(), true, 1, List.of(SUB_URL));
        leafUnderSub = TestCertificates.certificate(
                "CN=www.example.com", SUB_DN, leafKey.getPublic(), subKey.getPrivate(), false, -1, List.of(LEAF_URL));
        leafUnderMid = TestCertificates.certificate(
                "CN=www.example.com", MID_DN, leafKey.getPublic(), midKey.getPrivate(), false, -1, List.of(SUB_URL));
        trustManager = TestCertificates.trustManager(root);
        anchors = TestCertificates.anchors(root);
    }

    /** Serves certificates by URL and records every request. */
    private static final class FakeSource implements AiaIssuerFetcher.Source {
        final Map<String, AiaIssuerFetcher.Result> responses = new HashMap<>();
        final List<String> requested = new ArrayList<>();

        FakeSource serve(String url, X509Certificate... certs) {
            responses.put(url, new AiaIssuerFetcher.Result(AiaIssuerFetcher.Status.OK, List.of(certs), "fetched"));
            return this;
        }

        FakeSource answer(String url, AiaIssuerFetcher.Status status) {
            responses.put(url, new AiaIssuerFetcher.Result(status, List.of(), "scripted " + status));
            return this;
        }

        @Override
        public AiaIssuerFetcher.Result fetch(String url, Duration budget) {
            requested.add(url);
            return responses.getOrDefault(
                    url, new AiaIssuerFetcher.Result(AiaIssuerFetcher.Status.UNUSABLE, List.of(), "HTTP 404"));
        }
    }

    private static ChainCompleter.Result complete(List<X509Certificate> served, AiaIssuerFetcher.Source source) {
        return ChainCompleter.complete(served, "UNKNOWN", trustManager, anchors, source, ChainCompleter.TOTAL_BUDGET);
    }

    @Test
    void sanity_fullChainValidatesWithTheTestTrustManager() throws Exception {
        trustManager.checkServerTrusted(new X509Certificate[] {leafUnderMid, mid}, "UNKNOWN");
    }

    @Test
    void leafOnly_missingIntermediateFetched_completed() {
        FakeSource source = new FakeSource().serve(SUB_URL, mid);
        ChainCompleter.Result result = complete(List.of(leafUnderMid), source);

        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.COMPLETED);
        assertThat(source.requested).containsExactly(SUB_URL);
        assertThat(result.servedCertificates()).isEqualTo(1);
        assertThat(result.missingIssuer()).isEqualTo("CN=Example Intermediate CA,O=Example Trust");
        assertThat(result.fetched()).singleElement().satisfies(ca -> {
            assertThat(ca.commonName()).isEqualTo("Example Intermediate CA");
            assertThat(ca.sha256Fingerprint()).matches("([0-9A-F]{2}:){31}[0-9A-F]{2}");
            assertThat(ca.role()).isEqualTo(CaKeyInspector.Role.INTERMEDIATE);
        });
        assertThat(result.root().commonName()).isEqualTo("Example Root CA");
        assertThat(result.fetchedCertificates()).containsExactly(mid);
    }

    @Test
    void twoMissingLevels_bothFetched_inPathOrder() {
        FakeSource source = new FakeSource().serve(LEAF_URL, sub).serve(SUB_URL, mid);
        ChainCompleter.Result result = complete(List.of(leafUnderSub), source);

        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.COMPLETED);
        assertThat(source.requested).containsExactly(LEAF_URL, SUB_URL);
        assertThat(result.fetched()).extracting(CaKeyInspector.CaCertificate::commonName)
                .containsExactly("Example Issuing CA", "Example Intermediate CA");
        assertThat(result.missingIssuer()).isEqualTo("CN=Example Issuing CA,O=Example Trust");
    }

    @Test
    void secondLevelMissing_firstServed_onlyTheMissingOneFetched() {
        FakeSource source = new FakeSource().serve(SUB_URL, mid);
        ChainCompleter.Result result = complete(List.of(leafUnderSub, sub), source);

        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.COMPLETED);
        assertThat(source.requested).containsExactly(SUB_URL);
        assertThat(result.servedCertificates()).isEqualTo(2);
        assertThat(result.missingIssuer()).isEqualTo("CN=Example Intermediate CA,O=Example Trust");
        assertThat(result.fetched()).extracting(CaKeyInspector.CaCertificate::commonName)
                .containsExactly("Example Intermediate CA");
    }

    @Test
    void threeMissingLevels_stopsAfterTwoFetches_notCompleted() throws Exception {
        KeyPair extraKey = TestCertificates.rsa();
        String extraDn = "CN=Example Extra CA";
        X509Certificate extra = TestCertificates.certificate(
                extraDn, SUB_DN, extraKey.getPublic(), subKey.getPrivate(), true, 0, List.of("http://crt.example.test/x.crt"));
        X509Certificate deepLeaf = TestCertificates.certificate(
                "CN=deep.example.com", extraDn, leafKey.getPublic(), extraKey.getPrivate(), false, -1,
                List.of("http://crt.example.test/extra.crt"));
        FakeSource source = new FakeSource()
                .serve("http://crt.example.test/extra.crt", extra)
                .serve("http://crt.example.test/x.crt", sub)
                .serve(SUB_URL, mid);
        ChainCompleter.Result result = complete(List.of(deepLeaf), source);

        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.NOT_COMPLETED);
        assertThat(source.requested).hasSize(ChainCompleter.MAX_FETCHED_CERTIFICATES);
    }

    @Test
    void selfSignedLeaf_noFetchAttempted() throws Exception {
        KeyPair key = TestCertificates.rsa();
        X509Certificate selfSigned = TestCertificates.certificate(
                "CN=self.example.com", "CN=self.example.com", key.getPublic(), key.getPrivate(), false, -1, List.of(LEAF_URL));
        FakeSource source = new FakeSource().serve(LEAF_URL, mid);

        ChainCompleter.Result result = complete(List.of(selfSigned), source);

        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.SELF_ISSUED);
        assertThat(source.requested).isEmpty();
        assertThat(result.fetched()).isEmpty();
        assertThat(result.missingIssuer()).isNull();
    }

    @Test
    void untrustedPrivateRootServed_noFetch() throws Exception {
        KeyPair privateRootKey = TestCertificates.rsa();
        X509Certificate privateRoot = TestCertificates.certificate(
                "CN=Corp Private Root", "CN=Corp Private Root", privateRootKey.getPublic(), privateRootKey.getPrivate(),
                true, 1, List.of());
        X509Certificate leaf = TestCertificates.certificate(
                "CN=intranet.example.com", "CN=Corp Private Root", leafKey.getPublic(), privateRootKey.getPrivate(),
                false, -1, List.of("http://pki.example.test/root.crt"));
        FakeSource source = new FakeSource().serve("http://pki.example.test/root.crt", privateRoot);

        assertThat(complete(List.of(leaf, privateRoot), source).outcome()).isEqualTo(ChainCompleter.Outcome.SELF_ISSUED);
        assertThat(source.requested).isEmpty();

        // Leaf only: the private root is fetched, is a CA and issued the leaf, but is no trust
        // anchor - a fetched certificate never becomes one.
        ChainCompleter.Result leafOnly = complete(List.of(leaf), source);
        assertThat(leafOnly.outcome()).isEqualTo(ChainCompleter.Outcome.NOT_COMPLETED);
        assertThat(source.requested).containsExactly("http://pki.example.test/root.crt");
        assertThat(leafOnly.root()).isNull();
    }

    @Test
    void fetchedCertificateThatDidNotIssueTheLeaf_ignored() throws Exception {
        KeyPair impostorKey = TestCertificates.rsa();
        // Right name, wrong key: the leaf's signature does not verify.
        X509Certificate impostor = TestCertificates.certificate(
                MID_DN, ROOT_DN, impostorKey.getPublic(), rootKey.getPrivate(), true, 1, List.of());
        FakeSource source = new FakeSource().serve(SUB_URL, impostor);

        ChainCompleter.Result result = complete(List.of(leafUnderMid), source);

        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.NOT_COMPLETED);
        assertThat(result.detail()).contains("no CA certificate that issued");
    }

    @Test
    void fetchedNonCaCertificate_ignoredEvenThoughItsKeyVerifies() throws Exception {
        X509Certificate notCa = TestCertificates.certificate(
                MID_DN, ROOT_DN, midKey.getPublic(), rootKey.getPrivate(), false, -1, List.of());
        FakeSource source = new FakeSource().serve(SUB_URL, notCa);

        assertThat(complete(List.of(leafUnderMid), source).outcome()).isEqualTo(ChainCompleter.Outcome.NOT_COMPLETED);
    }

    @Test
    void bundleWithTheIssuerAmongOthers_issuerPicked() {
        FakeSource source = new FakeSource().serve(SUB_URL, root, sub, mid);
        ChainCompleter.Result result = complete(List.of(leafUnderMid), source);
        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.COMPLETED);
        assertThat(result.fetchedCertificates()).containsExactly(mid);
    }

    @Test
    void fetchUnavailable_fetchFailed() {
        FakeSource source = new FakeSource().answer(SUB_URL, AiaIssuerFetcher.Status.UNAVAILABLE);
        ChainCompleter.Result result = complete(List.of(leafUnderMid), source);
        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.FETCH_FAILED);
        assertThat(result.missingIssuer()).isEqualTo("CN=Example Intermediate CA,O=Example Trust");
    }

    @Test
    void firstUrlUnavailable_secondServesIssuer_completed() throws Exception {
        X509Certificate twoUrls = TestCertificates.certificate(
                "CN=www.example.com", MID_DN, leafKey.getPublic(), midKey.getPrivate(), false, -1,
                List.of("http://down.example.test/a.crt", SUB_URL, "http://third.example.test/never.crt"));
        FakeSource source = new FakeSource()
                .answer("http://down.example.test/a.crt", AiaIssuerFetcher.Status.UNAVAILABLE)
                .serve(SUB_URL, mid)
                .serve("http://third.example.test/never.crt", mid);

        assertThat(complete(List.of(twoUrls), source).outcome()).isEqualTo(ChainCompleter.Outcome.COMPLETED);
        assertThat(source.requested).containsExactly("http://down.example.test/a.crt", SUB_URL);
    }

    @Test
    void atMostTwoUrlsTriedPerCertificate() throws Exception {
        X509Certificate threeUrls = TestCertificates.certificate(
                "CN=www.example.com", MID_DN, leafKey.getPublic(), midKey.getPrivate(), false, -1,
                List.of("http://a.example.test/1", "http://b.example.test/2", "http://c.example.test/3"));
        FakeSource source = new FakeSource().serve("http://c.example.test/3", mid);

        assertThat(complete(List.of(threeUrls), source).outcome()).isEqualTo(ChainCompleter.Outcome.NOT_COMPLETED);
        assertThat(source.requested).containsExactly("http://a.example.test/1", "http://b.example.test/2");
    }

    @Test
    void urlRefusedByPolicy_noUsableUrl_definite() {
        FakeSource source = new FakeSource().answer(SUB_URL, AiaIssuerFetcher.Status.REFUSED_URL);
        assertThat(complete(List.of(leafUnderMid), source).outcome()).isEqualTo(ChainCompleter.Outcome.NO_CA_ISSUERS_URL);
    }

    @Test
    void noAiaExtension_noFetch() throws Exception {
        X509Certificate noAia = TestCertificates.certificate(
                new X500Principal("CN=www.example.com"), new X500Principal(MID_DN), leafKey.getPublic(),
                midKey.getPrivate(), false);
        FakeSource source = new FakeSource();
        assertThat(complete(List.of(noAia), source).outcome()).isEqualTo(ChainCompleter.Outcome.NO_CA_ISSUERS_URL);
        assertThat(source.requested).isEmpty();
    }

    @Test
    void servedChainAlreadyReachesRoot_pathBuilt_noFetch() {
        FakeSource source = new FakeSource().serve(SUB_URL, mid);
        assertThat(complete(List.of(leafUnderMid, mid), source).outcome()).isEqualTo(ChainCompleter.Outcome.PATH_BUILT);
        assertThat(source.requested).isEmpty();
    }

    /** "Validates" is the trust manager's verdict, not just "a path was found": an expired leaf stays untrusted. */
    @Test
    void completedPathThatFailsValidation_notCompleted() throws Exception {
        Instant now = Instant.now();
        X509Certificate expiredLeaf = TestCertificates.certificate(
                new X500Principal("CN=old.example.com"), new X500Principal(MID_DN), leafKey.getPublic(),
                midKey.getPrivate(), false, -1, List.of(SUB_URL), now.minus(30, ChronoUnit.DAYS),
                now.minus(1, ChronoUnit.DAYS));
        FakeSource source = new FakeSource().serve(SUB_URL, mid);

        ChainCompleter.Result result = complete(List.of(expiredLeaf), source);

        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.NOT_COMPLETED);
        assertThat(result.detail()).isEqualTo("completed chain does not validate");
    }

    @Test
    void noBudgetLeft_fetchFailed_withoutRequesting() {
        FakeSource source = new FakeSource().serve(SUB_URL, mid);
        ChainCompleter.Result result =
                ChainCompleter.complete(List.of(leafUnderMid), "UNKNOWN", trustManager, anchors, source, Duration.ZERO);
        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.FETCH_FAILED);
        assertThat(source.requested).isEmpty();
    }

    @Test
    void sourceThatThrows_nullNotAnException() {
        AiaIssuerFetcher.Source throwing = (url, budget) -> {
            throw new IllegalStateException("boom");
        };
        assertThat(complete(List.of(leafUnderMid), throwing)).isNull();
        assertThat(ChainCompleter.complete(null, "UNKNOWN", trustManager, anchors, throwing, Duration.ofSeconds(1)))
                .isNull();
        assertThat(ChainCompleter.complete(List.of(leafUnderMid), "UNKNOWN", trustManager, Set.of(), throwing,
                        Duration.ofSeconds(1)))
                .isNull();
    }

    @Test
    void hostileIssuerAndFetchedNames_sanitised() throws Exception {
        X500Principal hostile = TestCertificates.rawCommonName("Evil\r\n<script>\u0000CA" + "x".repeat(600));
        KeyPair hostileKey = TestCertificates.rsa();
        X509Certificate hostileCa = TestCertificates.certificate(
                hostile, new X500Principal(ROOT_DN), hostileKey.getPublic(), rootKey.getPrivate(), true, 0, List.of(),
                Instant.now().minus(1, ChronoUnit.DAYS), Instant.now().plus(30, ChronoUnit.DAYS));
        X509Certificate leaf = TestCertificates.certificate(
                new X500Principal("CN=www.example.com"), hostile, leafKey.getPublic(), hostileKey.getPrivate(), false, -1,
                List.of(LEAF_URL), Instant.now().minus(1, ChronoUnit.DAYS), Instant.now().plus(30, ChronoUnit.DAYS));
        ChainCompleter.Result result = complete(List.of(leaf), new FakeSource().serve(LEAF_URL, hostileCa));

        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.COMPLETED);
        assertThat(result.missingIssuer()).doesNotContain("\r").doesNotContain("\n").doesNotContain("\u0000")
                .hasSizeLessThanOrEqualTo(256).endsWith("...");
        assertThat(result.fetched().get(0).commonName()).startsWith("Evil <script> CAxxx")
                .hasSize(CaKeyInspector.MAX_COMMON_NAME_CHARS);
    }

    /** The P-256 CA rule now sees the completed path: a fetched P-256 intermediate is listed. */
    @Test
    void completedPath_feedsTheP256CaCheck() throws Exception {
        KeyPair p256Key = TestCertificates.ec("secp256r1");
        X509Certificate p256Mid = TestCertificates.certificate(
                MID_DN, ROOT_DN, p256Key.getPublic(), rootKey.getPrivate(), true, 1, List.of());
        X509Certificate leaf = TestCertificates.certificate(
                "CN=www.example.com", MID_DN, leafKey.getPublic(), p256Key.getPrivate(), false, -1, List.of(SUB_URL));
        ChainCompleter.Result result = complete(List.of(leaf), new FakeSource().serve(SUB_URL, p256Mid));
        assertThat(result.outcome()).isEqualTo(ChainCompleter.Outcome.COMPLETED);

        CaKeyInspector.Result servedOnly = CaKeyInspector.inspect(List.of(leaf), anchors);
        assertThat(servedOnly.pathToTrustedRootBuilt()).isFalse();
        assertThat(servedOnly.caCertificates()).isEmpty();

        CaKeyInspector.Result completed = CaKeyInspector.inspect(TlsFetcher.caKeyCheckChain(List.of(leaf), result), anchors);
        assertThat(completed.pathToTrustedRootBuilt()).isTrue();
        assertThat(completed.caCertificates()).extracting(CaKeyInspector.CaCertificate::commonName)
                .containsExactly("Example Intermediate CA", "Example Root CA");
        assertThat(completed.caCertificates().get(0).ecdsaP256()).isTrue();
    }

    @Test
    void caKeyCheckChain_unchangedUnlessCompleted() {
        List<X509Certificate> served = List.of(leafUnderMid);
        ChainCompleter.Result failed = complete(served, new FakeSource().answer(SUB_URL, AiaIssuerFetcher.Status.UNAVAILABLE));
        assertThat(TlsFetcher.caKeyCheckChain(served, failed)).isSameAs(served);
        assertThat(TlsFetcher.caKeyCheckChain(served, null)).isSameAs(served);
    }

    @Test
    void authType_asTheJsseClientPassesIt() {
        assertThat(ChainCompleter.authType("TLSv1.3", "TLS_AES_128_GCM_SHA256")).isEqualTo("UNKNOWN");
        assertThat(ChainCompleter.authType("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")).isEqualTo("ECDHE_RSA");
        assertThat(ChainCompleter.authType("TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")).isEqualTo("ECDHE_ECDSA");
        assertThat(ChainCompleter.authType("TLSv1.2", "TLS_RSA_WITH_AES_128_CBC_SHA")).isEqualTo("RSA");
        assertThat(ChainCompleter.authType("TLSv1.2", null)).isEqualTo("UNKNOWN");
        assertThat(ChainCompleter.authType("TLSv1.2", "garbage")).isEqualTo("UNKNOWN");
    }
}
