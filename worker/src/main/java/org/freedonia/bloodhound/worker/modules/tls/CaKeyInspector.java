package org.freedonia.bloodhound.worker.modules.tls;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;
import org.freedonia.bloodhound.worker.modules.common.ServerText;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Lists the CA certificates in a host's certificate path and whether each one's own key is ECDSA
 * P-256 - the input to TLS_CERT_CHAIN_ECDSA_P256_CA. No network access: the path runs from the
 * leaf through the served certificates to a root in the JVM's default trust store (see
 * {@link #resolveTrustAnchor}); served certificates off that path are ignored. This class fetches
 * nothing. When no path to a trusted root can be built every served CA certificate is listed
 * instead - unless ChainCompleter fetched and verified the missing intermediates, in which case
 * TlsFetcher passes them in after the served certificates and the completed path is listed (see
 * TlsFetcher#fetch).
 *
 * <p>The chain comes from the scanned server and may be hostile: every subject name is reduced by
 * {@link ServerText#sanitize} (in {@link CaCertificate}'s constructor), the number of certificates
 * examined is capped, and any failure makes {@link #inspect} return null ("not evaluated") rather
 * than throw.
 */
public final class CaKeyInspector {

    private static final Logger log = LoggerFactory.getLogger(CaKeyInspector.class);

    /** Most served certificates examined; the JDK client already rejects chains over 10 by default. */
    static final int MAX_SERVED_CERTIFICATES = 16;

    /** Longest certificate subject common name kept. */
    static final int MAX_COMMON_NAME_CHARS = 128;

    private static final int MAX_KEY_TYPE_CHARS = 64;

    /** OID 1.2.840.10045.3.1.7 - NIST P-256, a.k.a. secp256r1 / prime256v1. */
    private static final String P256_OID = "1.2.840.10045.3.1.7";

    private static final ECParameterSpec P256 = namedCurve(P256_OID);

    private static volatile Set<TrustAnchor> defaultTrustAnchors;

    private static volatile X509TrustManager defaultTrustManager;

    private CaKeyInspector() {}

    public enum Role {
        INTERMEDIATE,
        ROOT;

        public String label() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    /**
     * commonName: the subject CN (the whole subject DN when there is none), sanitised and capped
     * here so no caller can store the server's raw text. sha256Fingerprint: colon-separated
     * upper-case hex, as {@code openssl x509 -fingerprint -sha256} prints it, or "unknown" for a
     * trust anchor held without its certificate. keyType: e.g. "EC P-256", "RSA 2048", "Ed25519".
     */
    public record CaCertificate(Role role, String commonName, String sha256Fingerprint, String keyType, boolean ecdsaP256) {
        public CaCertificate {
            Objects.requireNonNull(role, "role");
            commonName = ServerText.sanitize(commonName, MAX_COMMON_NAME_CHARS);
            sha256Fingerprint = sha256Fingerprint == null ? "unknown" : sha256Fingerprint;
            keyType = ServerText.sanitize(keyType, MAX_KEY_TYPE_CHARS);
        }
    }

    /**
     * caCertificates: when a path to a trust anchor was built, the CA certificates on that path
     * (INTERMEDIATE, in path order: served ones, plus any intermediates ChainCompleter fetched
     * and TlsFetcher passed in) then the anchor (ROOT, served or not) - served
     * certificates off the path are ignored, as browsers ignore them. When no path could be built
     * (pathToTrustedRootBuilt false: an incomplete or private chain), every CA certificate the
     * server sent after the leaf, in the order sent; an unserved root cannot be seen then. The
     * leaf is never listed.
     */
    public record Result(List<CaCertificate> caCertificates, boolean pathToTrustedRootBuilt) {
        public Result {
            caCertificates = List.copyOf(caCertificates);
        }
    }

    /** {@link #inspect(List, Set)} against the JVM's default trust store - the same one TlsFetcher's chain-trust check uses. */
    public static Result inspect(List<X509Certificate> served) {
        Set<TrustAnchor> anchors;
        try {
            anchors = defaultTrustAnchors();
        } catch (Exception e) {
            log.warn("could not load the default trust store for the CA key check: {}", e.toString());
            return null;
        }
        return inspect(served, anchors);
    }

    /** Null when the chain is missing or empty, or anything about it could not be handled - the rule is then not evaluated for the host. */
    public static Result inspect(List<X509Certificate> served, Set<TrustAnchor> anchors) {
        if (served == null || served.isEmpty() || served.get(0) == null) {
            return null;
        }
        try {
            List<X509Certificate> examined = served.subList(0, Math.min(served.size(), MAX_SERVED_CERTIFICATES));
            X509Certificate leaf = examined.get(0);
            TrustPath path = resolveTrustAnchor(examined, anchors);

            List<CaCertificate> cas = new ArrayList<>();
            if (path == null) {
                // No path to a trusted root: every served CA certificate is all there is to judge.
                for (X509Certificate cert : examined.subList(1, examined.size())) {
                    if (cert == null || cert.getBasicConstraints() < 0) {
                        continue;
                    }
                    boolean selfIssued = cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal());
                    cas.add(describe(selfIssued ? Role.ROOT : Role.INTERMEDIATE, cert));
                }
                return new Result(cas, false);
            }
            // A path was built: only its certificates count, as in a browser. Served certificates
            // off the path (a stale extra intermediate, an unneeded root) are ignored.
            for (X509Certificate cert : path.intermediates()) {
                if (cert.getBasicConstraints() >= 0) {
                    cas.add(describe(Role.INTERMEDIATE, cert));
                }
            }
            TrustAnchor anchor = path.anchor();
            X509Certificate anchorCert = anchor.getTrustedCert();
            if (!leaf.equals(anchorCert)) {
                cas.add(anchorCert != null
                        ? describe(Role.ROOT, anchorCert)
                        : new CaCertificate(
                                Role.ROOT,
                                commonName(anchor.getCA()),
                                null,
                                keyType(anchor.getCAPublicKey()),
                                isEcdsaP256(anchor.getCAPublicKey())));
            }
            return new Result(cas, true);
        } catch (Exception e) {
            log.debug("CA key check failed: {}", e.toString());
            return null;
        }
    }

    /**
     * The served-only walk (see {@link #walk}) as a path to a trust anchor, or null when it does
     * not reach one.
     */
    private static TrustPath resolveTrustAnchor(List<X509Certificate> served, Set<TrustAnchor> anchors) {
        if (anchors == null || anchors.isEmpty()) {
            return null;
        }
        Walk walk = walk(served.get(0), served, anchors);
        return walk.anchor() == null ? null : new TrustPath(walk.intermediates(), walk.anchor());
    }

    /**
     * Walks up from the leaf "trusted first", as OpenSSL does by default: at each step, if a trust
     * anchor issued the current certificate (same subject as its issuer, and the anchor's key
     * verifies its signature) the path ends there; otherwise the next certificate is a candidate
     * that issued it (the first one, in list order). So a served cross-certificate for a root the
     * trust store already holds is not followed up to the older root that cross-signed it. The
     * JDK's PKIX CertPathBuilder does follow it: checked against well-known public sites it
     * resolved the older cross-signing root for several of them (e.g. ISRG Root X1 instead of X2)
     * where OpenSSL stops at the newer one. Validity dates, revocation and path constraints are
     * not checked: this only identifies which root the chain leads to (trust itself is judged by
     * the JDK's trust manager - see TlsFetcher#isChainTrusted and ChainCompleter). Nothing is
     * fetched here: the candidates are the served certificates, plus, for ChainCompleter only,
     * intermediates it fetched and checked. Each candidate is visited at most once, so an issuer
     * cycle ends.
     *
     * @param candidates certificates the walk may step through; the leaf may be among them
     * @return the certificates walked after the leaf, the anchor reached (null when none was) and
     *     the last certificate reached - the leaf when nothing issued it, otherwise the
     *     certificate whose issuer could not be found (the one to complete from)
     */
    static Walk walk(X509Certificate leaf, List<X509Certificate> candidates, Set<TrustAnchor> anchors) {
        X509Certificate current = leaf;
        Set<X509Certificate> visited = new HashSet<>();
        visited.add(current);
        List<X509Certificate> walked = new ArrayList<>();
        Set<TrustAnchor> trusted = anchors == null ? Set.of() : anchors;
        for (int step = 0; step <= candidates.size(); step++) {
            for (TrustAnchor anchor : trusted) {
                if (issuedBy(current, anchorSubject(anchor), anchorKey(anchor))) {
                    return new Walk(List.copyOf(walked), anchor, current);
                }
            }
            X509Certificate next = null;
            for (X509Certificate candidate : candidates) {
                if (candidate != null
                        && !visited.contains(candidate)
                        && issuedBy(current, candidate.getSubjectX500Principal(), candidate.getPublicKey())) {
                    next = candidate;
                    break;
                }
            }
            if (next == null) {
                break;
            }
            visited.add(next);
            walked.add(next);
            current = next;
        }
        return new Walk(List.copyOf(walked), null, current);
    }

    /** See {@link #walk}. anchor is null when the walk did not reach one. */
    record Walk(List<X509Certificate> intermediates, TrustAnchor anchor, X509Certificate last) {}

    /** intermediates: the served certificates walked after the leaf, in path order; anchor: where the walk ended. */
    private record TrustPath(List<X509Certificate> intermediates, TrustAnchor anchor) {}

    static X500Principal anchorSubject(TrustAnchor anchor) {
        return anchor.getTrustedCert() != null ? anchor.getTrustedCert().getSubjectX500Principal() : anchor.getCA();
    }

    static PublicKey anchorKey(TrustAnchor anchor) {
        return anchor.getTrustedCert() != null ? anchor.getTrustedCert().getPublicKey() : anchor.getCAPublicKey();
    }

    /** Names match and the signature verifies - the name check first, so only plausible issuers cost a verification. */
    static boolean issuedBy(X509Certificate cert, X500Principal issuerSubject, PublicKey issuerKey) {
        if (issuerSubject == null || issuerKey == null || !issuerSubject.equals(cert.getIssuerX500Principal())) {
            return false;
        }
        try {
            cert.verify(issuerKey);
            return true;
        } catch (Exception notThisIssuer) {
            return false;
        }
    }

    static CaCertificate describe(Role role, X509Certificate cert) throws Exception {
        PublicKey key = cert.getPublicKey();
        return new CaCertificate(
                role,
                commonName(cert.getSubjectX500Principal()),
                HexFormat.ofDelimiter(":").withUpperCase().formatHex(
                        MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())),
                keyType(key),
                isEcdsaP256(key));
    }

    /** The most specific CN, or the whole RFC 2253 subject when there is none. Unsanitised - see CaCertificate. */
    static String commonName(X500Principal subject) {
        String dn = subject.getName(X500Principal.RFC2253);
        try {
            String cn = null;
            for (Rdn rdn : new LdapName(dn).getRdns()) { // least specific first
                if ("CN".equalsIgnoreCase(rdn.getType()) && rdn.getValue() instanceof String value) {
                    cn = value;
                }
            }
            return cn != null ? cn : dn;
        } catch (Exception unparseable) {
            return dn;
        }
    }

    /**
     * True only for an EC key on NIST P-256 (OID 1.2.840.10045.3.1.7, secp256r1, prime256v1),
     * judged from the key's parsed curve parameters - so secp256k1 or brainpoolP256r1, also 256-bit
     * curves, never match, and neither do P-384, P-521, RSA or EdDSA. A key whose curve the JDK
     * cannot parse is not an {@link ECPublicKey} and does not match.
     */
    static boolean isEcdsaP256(PublicKey key) {
        return key instanceof ECPublicKey ec && isP256(ec.getParams());
    }

    /** Field, coefficients, base point, order and cofactor all equal to P-256's - explicitly encoded P-256 parameters match too. */
    static boolean isP256(ECParameterSpec spec) {
        return spec != null
                && P256.getCurve().equals(spec.getCurve())
                && P256.getGenerator().equals(spec.getGenerator())
                && P256.getOrder().equals(spec.getOrder())
                && P256.getCofactor() == spec.getCofactor();
    }

    /** For evidence and display only - the rule itself uses {@link #isEcdsaP256}. */
    static String keyType(PublicKey key) {
        if (key instanceof RSAPublicKey rsa) {
            return "RSA " + rsa.getModulus().bitLength();
        }
        if (key instanceof ECPublicKey ec) {
            return "EC " + curveName(ec.getParams());
        }
        if (key instanceof EdECPublicKey ed) {
            return ed.getParams().getName(); // Ed25519 / Ed448
        }
        return key == null ? "unknown" : key.getAlgorithm();
    }

    private static String curveName(ECParameterSpec spec) {
        if (isP256(spec)) {
            return "P-256";
        }
        try {
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(spec);
            String name = params.getParameterSpec(ECGenParameterSpec.class).getName();
            return switch (name) {
                case "secp384r1", "1.3.132.0.34" -> "P-384";
                case "secp521r1", "1.3.132.0.35" -> "P-521";
                default -> name;
            };
        } catch (Exception unnamed) {
            BigInteger order = spec.getOrder();
            return "unnamed " + (order == null ? "?" : order.bitLength()) + "-bit curve";
        }
    }

    private static ECParameterSpec namedCurve(String oid) {
        try {
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec(oid));
            return params.getParameterSpec(ECParameterSpec.class);
        } catch (Exception e) {
            throw new IllegalStateException("this JVM does not know curve " + oid, e);
        }
    }

    /** The default trust store's CA certificates, as the JDK's default X509TrustManager sees them. Loaded once. */
    static Set<TrustAnchor> defaultTrustAnchors() throws Exception {
        Set<TrustAnchor> cached = defaultTrustAnchors;
        if (cached != null) {
            return cached;
        }
        Set<TrustAnchor> anchors = new HashSet<>();
        for (X509Certificate ca : defaultTrustManager().getAcceptedIssuers()) {
            anchors.add(new TrustAnchor(ca, null));
        }
        defaultTrustAnchors = Set.copyOf(anchors);
        return defaultTrustAnchors;
    }

    /**
     * The X509TrustManager an {@code SSLContext} initialised with no trust managers uses - the one
     * TlsFetcher#isChainTrusted's handshake validates with. Same factory algorithm, same default
     * trust store. Loaded once.
     */
    static X509TrustManager defaultTrustManager() throws Exception {
        X509TrustManager cached = defaultTrustManager;
        if (cached != null) {
            return cached;
        }
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init((KeyStore) null);
        for (TrustManager manager : factory.getTrustManagers()) {
            if (manager instanceof X509TrustManager x509) {
                defaultTrustManager = x509;
                return x509;
            }
        }
        throw new KeyStoreException("no X509TrustManager in the default TrustManagerFactory");
    }
}
