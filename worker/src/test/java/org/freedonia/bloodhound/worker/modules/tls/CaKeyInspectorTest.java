package org.freedonia.bloodhound.worker.modules.tls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.spec.ECParameterSpec;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import javax.security.auth.x500.X500Principal;
import org.freedonia.bloodhound.worker.modules.tls.CaKeyInspector.CaCertificate;
import org.freedonia.bloodhound.worker.modules.tls.CaKeyInspector.Result;
import org.freedonia.bloodhound.worker.modules.tls.CaKeyInspector.Role;
import org.junit.jupiter.api.Test;

class CaKeyInspectorTest {

    private static final String ROOT_DN = "CN=Example Test Root,O=Example Test CA";
    private static final String INTERMEDIATE_DN = "CN=Example Test Intermediate,O=Example Test CA";
    private static final String LEAF_DN = "CN=www.example.test";

    private static Set<TrustAnchor> anchors(X509Certificate... roots) {
        java.util.Set<TrustAnchor> anchors = new java.util.HashSet<>();
        for (X509Certificate root : roots) {
            anchors.add(new TrustAnchor(root, null));
        }
        return anchors;
    }

    private static String fingerprint(X509Certificate cert) throws Exception {
        return HexFormat.ofDelimiter(":").withUpperCase()
                .formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
    }

    /** root -> intermediate -> leaf, each key as given; the root signs itself. */
    private record Chain(X509Certificate root, X509Certificate intermediate, X509Certificate leaf) {}

    private static Chain chain(KeyPair rootKey, KeyPair intermediateKey, KeyPair leafKey) throws Exception {
        X509Certificate root = TestCertificates.certificate(
                ROOT_DN, ROOT_DN, rootKey.getPublic(), rootKey.getPrivate(), true);
        X509Certificate intermediate = TestCertificates.certificate(
                INTERMEDIATE_DN, ROOT_DN, intermediateKey.getPublic(), rootKey.getPrivate(), true);
        X509Certificate leaf = TestCertificates.certificate(
                LEAF_DN, INTERMEDIATE_DN, leafKey.getPublic(), intermediateKey.getPrivate(), false);
        return new Chain(root, intermediate, leaf);
    }

    @Test
    void p256Intermediate_servedUnderRsaRoot_isTheOnlyMatch() throws Exception {
        Chain c = chain(TestCertificates.rsa(), TestCertificates.ec("secp256r1"), TestCertificates.rsa());

        Result result = CaKeyInspector.inspect(List.of(c.leaf(), c.intermediate()), anchors(c.root()));

        assertThat(result.pathToTrustedRootBuilt()).isTrue();
        assertThat(result.caCertificates()).containsExactly(
                new CaCertificate(Role.INTERMEDIATE, "Example Test Intermediate", fingerprint(c.intermediate()), "EC P-256", true),
                new CaCertificate(Role.ROOT, "Example Test Root", fingerprint(c.root()), "RSA 2048", false));
    }

    @Test
    void p256Root_notServed_isResolvedFromTheTrustAnchors() throws Exception {
        Chain c = chain(TestCertificates.ec("secp256r1"), TestCertificates.rsa(), TestCertificates.rsa());

        Result result = CaKeyInspector.inspect(List.of(c.leaf(), c.intermediate()), anchors(c.root()));

        assertThat(result.pathToTrustedRootBuilt()).isTrue();
        assertThat(result.caCertificates()).extracting(CaCertificate::role, CaCertificate::ecdsaP256)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple(Role.INTERMEDIATE, false),
                        org.assertj.core.groups.Tuple.tuple(Role.ROOT, true));
        assertThat(result.caCertificates().get(1).sha256Fingerprint()).isEqualTo(fingerprint(c.root()));
        assertThat(result.caCertificates().get(1).keyType()).isEqualTo("EC P-256");
    }

    @Test
    void servedRoot_thatIsAlsoTheAnchor_isListedOnceAsRoot() throws Exception {
        Chain c = chain(TestCertificates.ec("secp256r1"), TestCertificates.rsa(), TestCertificates.rsa());

        Result result = CaKeyInspector.inspect(List.of(c.leaf(), c.intermediate(), c.root()), anchors(c.root()));

        assertThat(result.caCertificates()).extracting(CaCertificate::role)
                .containsExactly(Role.INTERMEDIATE, Role.ROOT);
        assertThat(result.caCertificates().get(1).ecdsaP256()).isTrue();
    }

    /**
     * New root B (P-384) is cross-signed by old root A (P-256), and the server sends that
     * cross-certificate. When the trust store holds B itself the path ends at B, as OpenSSL builds
     * it; only when it holds A alone does the path run through the cross-certificate to A.
     */
    @Test
    void crossSignedRoot_pathEndsAtTheTrustedNewRoot_notTheOldCrossSigner() throws Exception {
        KeyPair oldRootKey = TestCertificates.ec("secp256r1");
        KeyPair newRootKey = TestCertificates.ec("secp384r1");
        KeyPair intermediateKey = TestCertificates.rsa();
        String oldDn = "CN=Example Old Root";
        String newDn = "CN=Example New Root";
        X509Certificate oldRoot = TestCertificates.certificate(oldDn, oldDn, oldRootKey.getPublic(), oldRootKey.getPrivate(), true);
        X509Certificate newRoot = TestCertificates.certificate(newDn, newDn, newRootKey.getPublic(), newRootKey.getPrivate(), true);
        X509Certificate crossSigned = TestCertificates.certificate(newDn, oldDn, newRootKey.getPublic(), oldRootKey.getPrivate(), true);
        X509Certificate intermediate = TestCertificates.certificate(
                INTERMEDIATE_DN, newDn, intermediateKey.getPublic(), newRootKey.getPrivate(), true);
        X509Certificate leaf = TestCertificates.certificate(
                LEAF_DN, INTERMEDIATE_DN, TestCertificates.rsa().getPublic(), intermediateKey.getPrivate(), false);
        List<X509Certificate> served = List.of(leaf, intermediate, crossSigned);

        // The cross-certificate is off this path, so it is not listed.
        Result bothTrusted = CaKeyInspector.inspect(served, anchors(oldRoot, newRoot));
        assertThat(bothTrusted.caCertificates())
                .extracting(CaCertificate::role, CaCertificate::sha256Fingerprint, CaCertificate::ecdsaP256)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple(Role.INTERMEDIATE, fingerprint(intermediate), false),
                        org.assertj.core.groups.Tuple.tuple(Role.ROOT, fingerprint(newRoot), false));

        Result onlyOldTrusted = CaKeyInspector.inspect(served, anchors(oldRoot));
        assertThat(onlyOldTrusted.caCertificates())
                .extracting(CaCertificate::role, CaCertificate::sha256Fingerprint, CaCertificate::ecdsaP256)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple(Role.INTERMEDIATE, fingerprint(intermediate), false),
                        org.assertj.core.groups.Tuple.tuple(Role.INTERMEDIATE, fingerprint(crossSigned), false),
                        org.assertj.core.groups.Tuple.tuple(Role.ROOT, fingerprint(oldRoot), true));
    }

    @Test
    void offPathP256Ca_besideACompliantPath_isIgnored() throws Exception {
        Chain c = chain(TestCertificates.rsa(), TestCertificates.ec("secp384r1"), TestCertificates.rsa());
        KeyPair staleKey = TestCertificates.ec("secp256r1");
        X509Certificate staleP256 = TestCertificates.certificate(
                "CN=Example Stale P256 CA", ROOT_DN, staleKey.getPublic(), TestCertificates.rsa().getPrivate(), true);

        Result result = CaKeyInspector.inspect(List.of(c.leaf(), staleP256, c.intermediate()), anchors(c.root()));

        assertThat(result.pathToTrustedRootBuilt()).isTrue();
        assertThat(result.caCertificates()).extracting(CaCertificate::sha256Fingerprint)
                .containsExactly(fingerprint(c.intermediate()), fingerprint(c.root()));
        assertThat(result.caCertificates()).noneMatch(CaCertificate::ecdsaP256);
    }

    @Test
    void p256IntermediateOnPath_offPathRsaCaIgnored_onlyThePathListed() throws Exception {
        Chain c = chain(TestCertificates.rsa(), TestCertificates.ec("secp256r1"), TestCertificates.rsa());
        X509Certificate extraRsa = TestCertificates.certificate(
                "CN=Example Unrelated RSA CA", "CN=Example Unrelated RSA CA",
                TestCertificates.rsa().getPublic(), TestCertificates.rsa().getPrivate(), true);

        Result result = CaKeyInspector.inspect(List.of(c.leaf(), c.intermediate(), extraRsa), anchors(c.root()));

        assertThat(result.caCertificates())
                .extracting(CaCertificate::role, CaCertificate::sha256Fingerprint, CaCertificate::ecdsaP256)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple(Role.INTERMEDIATE, fingerprint(c.intermediate()), true),
                        org.assertj.core.groups.Tuple.tuple(Role.ROOT, fingerprint(c.root()), false));
    }

    @Test
    void noPath_fallbackListsEveryServedCa() throws Exception {
        Chain c = chain(TestCertificates.rsa(), TestCertificates.ec("secp256r1"), TestCertificates.rsa());
        X509Certificate extraRsa = TestCertificates.certificate(
                "CN=Example Unrelated RSA CA", "CN=Example Unrelated RSA CA",
                TestCertificates.rsa().getPublic(), TestCertificates.rsa().getPrivate(), true);

        Result result = CaKeyInspector.inspect(List.of(c.leaf(), c.intermediate(), extraRsa, c.root()), anchors());

        assertThat(result.pathToTrustedRootBuilt()).isFalse();
        assertThat(result.caCertificates())
                .extracting(CaCertificate::role, CaCertificate::sha256Fingerprint)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple(Role.INTERMEDIATE, fingerprint(c.intermediate())),
                        org.assertj.core.groups.Tuple.tuple(Role.ROOT, fingerprint(extraRsa)),
                        org.assertj.core.groups.Tuple.tuple(Role.ROOT, fingerprint(c.root())));
    }

    /** A issued by B and B issued by A, with valid signatures both ways: the walk must still end. */
    @Test
    void issuerCycle_terminates_withoutAPath() throws Exception {
        KeyPair a = TestCertificates.ec("secp256r1");
        KeyPair b = TestCertificates.rsa();
        X509Certificate certA = TestCertificates.certificate("CN=Example Cycle A", "CN=Example Cycle B", a.getPublic(), b.getPrivate(), true);
        X509Certificate certB = TestCertificates.certificate("CN=Example Cycle B", "CN=Example Cycle A", b.getPublic(), a.getPrivate(), true);
        X509Certificate leaf = TestCertificates.certificate(
                LEAF_DN, "CN=Example Cycle A", TestCertificates.rsa().getPublic(), a.getPrivate(), false);
        KeyPair unrelated = TestCertificates.rsa();
        X509Certificate unrelatedRoot = TestCertificates.certificate(
                ROOT_DN, ROOT_DN, unrelated.getPublic(), unrelated.getPrivate(), true);

        Result result = CaKeyInspector.inspect(List.of(leaf, certA, certB), anchors(unrelatedRoot));

        assertThat(result.pathToTrustedRootBuilt()).isFalse();
        assertThat(result.caCertificates()).extracting(CaCertificate::commonName)
                .containsExactly("Example Cycle A", "Example Cycle B");
    }

    @Test
    void p384Chain_noMatch() throws Exception {
        Chain c = chain(TestCertificates.ec("secp384r1"), TestCertificates.ec("secp384r1"), TestCertificates.ec("secp384r1"));

        Result result = CaKeyInspector.inspect(List.of(c.leaf(), c.intermediate()), anchors(c.root()));

        assertThat(result.pathToTrustedRootBuilt()).isTrue();
        assertThat(result.caCertificates()).hasSize(2).noneMatch(CaCertificate::ecdsaP256)
                .allSatisfy(ca -> assertThat(ca.keyType()).isEqualTo("EC P-384"));
    }

    @Test
    void rsaChain_noMatch() throws Exception {
        Chain c = chain(TestCertificates.rsa(), TestCertificates.rsa(), TestCertificates.rsa());

        Result result = CaKeyInspector.inspect(List.of(c.leaf(), c.intermediate()), anchors(c.root()));

        assertThat(result.caCertificates()).hasSize(2).noneMatch(CaCertificate::ecdsaP256);
    }

    @Test
    void p256Leaf_underRsaCas_neverMatches() throws Exception {
        Chain c = chain(TestCertificates.rsa(), TestCertificates.rsa(), TestCertificates.ec("secp256r1"));

        Result result = CaKeyInspector.inspect(List.of(c.leaf(), c.intermediate()), anchors(c.root()));

        assertThat(result.pathToTrustedRootBuilt()).isTrue();
        assertThat(result.caCertificates()).hasSize(2).noneMatch(CaCertificate::ecdsaP256);
    }

    @Test
    void otherTwoFiftySixBitCurves_onServedCas_doNotMatch() throws Exception {
        KeyPair root = TestCertificates.rsa();
        X509Certificate rootCert = TestCertificates.certificate(ROOT_DN, ROOT_DN, root.getPublic(), root.getPrivate(), true);
        X509Certificate k1 = TestCertificates.certificate(
                "CN=K1 CA", ROOT_DN, TestCertificates.publicKeyOn("secp256k1"), root.getPrivate(), true);
        X509Certificate brainpool = TestCertificates.certificate(
                "CN=Brainpool CA", ROOT_DN, TestCertificates.publicKeyOn("brainpoolP256r1"), root.getPrivate(), true);
        // Neither CA key can sign on this JDK, so the leaf is signed by the root.
        X509Certificate leaf = TestCertificates.certificate(
                LEAF_DN, ROOT_DN, TestCertificates.rsa().getPublic(), root.getPrivate(), false);

        // No trust anchors, so no path: every served CA is listed (the fallback), and neither matches.
        Result result = CaKeyInspector.inspect(List.of(leaf, k1, brainpool), anchors());

        assertThat(result.caCertificates()).extracting(CaCertificate::commonName, CaCertificate::keyType, CaCertificate::ecdsaP256)
                .contains(
                        org.assertj.core.groups.Tuple.tuple("K1 CA", "EC secp256k1", false),
                        org.assertj.core.groups.Tuple.tuple("Brainpool CA", "EC brainpoolP256r1", false));
        assertThat(result.caCertificates()).noneMatch(CaCertificate::ecdsaP256);
    }

    @Test
    void curveCheck_onParameters_matchesP256Only() throws Exception {
        assertThat(CaKeyInspector.isP256(TestCertificates.curveParameters("secp256r1"))).isTrue();
        assertThat(CaKeyInspector.isP256(TestCertificates.curveParameters("1.2.840.10045.3.1.7"))).isTrue();
        assertThat(CaKeyInspector.isP256(TestCertificates.curveParameters("secp256k1"))).isFalse();
        assertThat(CaKeyInspector.isP256(TestCertificates.curveParameters("brainpoolP256r1"))).isFalse();
        assertThat(CaKeyInspector.isP256(TestCertificates.curveParameters("secp384r1"))).isFalse();
        assertThat(CaKeyInspector.isP256(TestCertificates.curveParameters("secp521r1"))).isFalse();
        assertThat(CaKeyInspector.isP256(null)).isFalse();

        // The same curve given as explicit parameters (not a named-curve object) still matches.
        ECParameterSpec named = TestCertificates.curveParameters("secp256r1");
        ECParameterSpec explicit = new ECParameterSpec(
                named.getCurve(), named.getGenerator(), named.getOrder(), named.getCofactor());
        assertThat(CaKeyInspector.isP256(explicit)).isTrue();
    }

    @Test
    void curveCheck_onKeys_rsaAndEdDsaAndOtherCurvesDoNotMatch() throws Exception {
        assertThat(CaKeyInspector.isEcdsaP256(TestCertificates.ec("secp256r1").getPublic())).isTrue();
        assertThat(CaKeyInspector.isEcdsaP256(TestCertificates.ec("secp384r1").getPublic())).isFalse();
        assertThat(CaKeyInspector.isEcdsaP256(TestCertificates.publicKeyOn("secp256k1"))).isFalse();
        assertThat(CaKeyInspector.isEcdsaP256(TestCertificates.rsa().getPublic())).isFalse();
        java.security.PublicKey ed25519 =
                java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic();
        assertThat(CaKeyInspector.isEcdsaP256(ed25519)).isFalse();
        assertThat(CaKeyInspector.keyType(ed25519)).isEqualTo("Ed25519");
    }

    @Test
    void selfSignedLeaf_evenAP256CaCertificate_isNeverListed() throws Exception {
        KeyPair key = TestCertificates.ec("secp256r1");
        X509Certificate selfSigned = TestCertificates.certificate(LEAF_DN, LEAF_DN, key.getPublic(), key.getPrivate(), true);
        X509Certificate unrelatedRoot = TestCertificates.certificate(
                ROOT_DN, ROOT_DN, TestCertificates.rsa().getPublic(), TestCertificates.rsa().getPrivate(), true);

        Result result = CaKeyInspector.inspect(List.of(selfSigned), anchors(unrelatedRoot));

        assertThat(result.caCertificates()).isEmpty();
        assertThat(result.pathToTrustedRootBuilt()).isFalse();
    }

    @Test
    void incompleteChain_servedCasStillEvaluated_unservedRootUnseen() throws Exception {
        Chain c = chain(TestCertificates.ec("secp256r1"), TestCertificates.ec("secp256r1"), TestCertificates.rsa());

        // Root not in the trust store: the served P-256 intermediate is still found.
        Result privateChain = CaKeyInspector.inspect(List.of(c.leaf(), c.intermediate()), anchors());
        assertThat(privateChain.pathToTrustedRootBuilt()).isFalse();
        assertThat(privateChain.caCertificates()).extracting(CaCertificate::role, CaCertificate::ecdsaP256)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(Role.INTERMEDIATE, true));

        // Intermediate not served: no path to the (P-256) root can be built, so nothing is seen.
        Result missingIntermediate = CaKeyInspector.inspect(List.of(c.leaf()), anchors(c.root()));
        assertThat(missingIntermediate.pathToTrustedRootBuilt()).isFalse();
        assertThat(missingIntermediate.caCertificates()).isEmpty();
    }

    @Test
    void hostileSubject_controlCharactersAndMarkup_sanitised() throws Exception {
        KeyPair root = TestCertificates.rsa();
        X509Certificate rootCert = TestCertificates.certificate(ROOT_DN, ROOT_DN, root.getPublic(), root.getPrivate(), true);
        KeyPair intermediateKey = TestCertificates.ec("secp256r1");
        X500Principal hostile = TestCertificates.rawCommonName(
                "Evil\u0007\u001b[31m CA\r\n<script>alert(1)</script>\u0000\u00e9nd");
        X509Certificate intermediate = TestCertificates.certificate(
                hostile, new X500Principal(ROOT_DN), intermediateKey.getPublic(), root.getPrivate(), true);
        X509Certificate leaf = TestCertificates.certificate(
                new X500Principal(LEAF_DN), hostile, TestCertificates.rsa().getPublic(), intermediateKey.getPrivate(), false);

        Result result = CaKeyInspector.inspect(List.of(leaf, intermediate), anchors(rootCert));

        String name = result.caCertificates().get(0).commonName();
        assertThat(name).isEqualTo("Evil [31m CA <script>alert(1)</script> nd");
        assertThat(name.chars()).allMatch(ch -> ch >= 0x20 && ch <= 0x7E);
    }

    @Test
    void overLongSubject_capped() throws Exception {
        KeyPair root = TestCertificates.rsa();
        X509Certificate rootCert = TestCertificates.certificate(ROOT_DN, ROOT_DN, root.getPublic(), root.getPrivate(), true);
        String longName = "A".repeat(5000);
        X509Certificate intermediate = TestCertificates.certificate(
                "CN=" + longName, ROOT_DN, TestCertificates.ec("secp256r1").getPublic(), root.getPrivate(), true);
        X509Certificate leaf = TestCertificates.certificate(
                LEAF_DN, "CN=" + longName, TestCertificates.rsa().getPublic(), root.getPrivate(), false);

        Result result = CaKeyInspector.inspect(List.of(leaf, intermediate), anchors(rootCert));

        String name = result.caCertificates().get(0).commonName();
        assertThat(name).hasSize(CaKeyInspector.MAX_COMMON_NAME_CHARS).endsWith("...");
    }

    @Test
    void subjectWithoutCommonName_fallsBackToTheWholeSubject() {
        assertThat(CaKeyInspector.commonName(new X500Principal("O=Example Test CA,C=GB")))
                .isEqualTo("O=Example Test CA,C=GB");
        assertThat(CaKeyInspector.commonName(new X500Principal("CN=Outer,OU=Unit,CN=Inner CA")))
                .isEqualTo("Outer");
    }

    @Test
    void caCertificate_sanitisesWhateverItIsGiven() {
        CaCertificate ca = new CaCertificate(Role.ROOT, "line\nbreak\u0000", null, "EC\tP-256", true);
        assertThat(ca.commonName()).isEqualTo("line break");
        assertThat(ca.keyType()).isEqualTo("EC P-256");
        assertThat(ca.sha256Fingerprint()).isEqualTo("unknown");
    }

    @Test
    void missingOrEmptyChain_notEvaluated() {
        assertThat(CaKeyInspector.inspect(null, Set.of())).isNull();
        assertThat(CaKeyInspector.inspect(List.of(), Set.of())).isNull();
    }

    @Test
    void certificateThatThrows_notEvaluatedRatherThanPropagating() throws Exception {
        Chain c = chain(TestCertificates.rsa(), TestCertificates.rsa(), TestCertificates.rsa());
        X509Certificate broken = mock(X509Certificate.class);
        when(broken.getBasicConstraints()).thenThrow(new IllegalStateException("malformed extension"));
        when(broken.getPublicKey()).thenThrow(new IllegalStateException("malformed key"));

        assertThat(CaKeyInspector.inspect(List.of(c.leaf(), broken), anchors(c.root()))).isNull();
    }

    @Test
    void servedChain_cappedAtTheExaminedMaximum() throws Exception {
        KeyPair root = TestCertificates.rsa();
        X509Certificate rootCert = TestCertificates.certificate(ROOT_DN, ROOT_DN, root.getPublic(), root.getPrivate(), true);
        X509Certificate leaf = TestCertificates.certificate(
                LEAF_DN, ROOT_DN, TestCertificates.rsa().getPublic(), root.getPrivate(), false);
        X509Certificate p256Ca = TestCertificates.certificate(
                "CN=Repeated CA", ROOT_DN, TestCertificates.ec("secp256r1").getPublic(), root.getPrivate(), true);
        List<X509Certificate> served = new java.util.ArrayList<>();
        served.add(leaf);
        for (int i = 0; i < 40; i++) {
            served.add(p256Ca);
        }

        // No path (no anchors), so the fallback lists served CAs - at most the examined maximum.
        Result result = CaKeyInspector.inspect(served, anchors());

        assertThat(result.caCertificates()).hasSize(CaKeyInspector.MAX_SERVED_CERTIFICATES - 1);
    }

    @Test
    void defaultTrustStore_loadsAndIsCached() throws Exception {
        Set<TrustAnchor> first = CaKeyInspector.defaultTrustAnchors();
        assertThat(first).isNotEmpty();
        assertThat(CaKeyInspector.defaultTrustAnchors()).isSameAs(first);
    }

    // ---- walk (shared with ChainCompleter) ----

    @Test
    void walk_leafOnly_endsAtTheLeaf_noAnchor() throws Exception {
        KeyPair rootKey = TestCertificates.rsa();
        KeyPair midKey = TestCertificates.rsa();
        X509Certificate root = TestCertificates.certificate(ROOT_DN, ROOT_DN, rootKey.getPublic(), rootKey.getPrivate(), true);
        X509Certificate mid = TestCertificates.certificate(
                INTERMEDIATE_DN, ROOT_DN, midKey.getPublic(), rootKey.getPrivate(), true);
        X509Certificate leaf = TestCertificates.certificate(
                LEAF_DN, INTERMEDIATE_DN, TestCertificates.rsa().getPublic(), midKey.getPrivate(), false);

        CaKeyInspector.Walk incomplete = CaKeyInspector.walk(leaf, List.of(leaf), anchors(root));
        assertThat(incomplete.anchor()).isNull();
        assertThat(incomplete.last()).isSameAs(leaf);
        assertThat(incomplete.intermediates()).isEmpty();

        CaKeyInspector.Walk complete = CaKeyInspector.walk(leaf, List.of(leaf, mid), anchors(root));
        assertThat(complete.anchor().getTrustedCert()).isEqualTo(root);
        assertThat(complete.intermediates()).containsExactly(mid);
        assertThat(complete.last()).isSameAs(mid);

        // The mid is the furthest point reached when the root is not trusted.
        CaKeyInspector.Walk untrusted = CaKeyInspector.walk(leaf, List.of(leaf, mid), Set.of());
        assertThat(untrusted.anchor()).isNull();
        assertThat(untrusted.last()).isSameAs(mid);
    }
}
