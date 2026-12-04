package org.freedonia.bloodhound.worker.modules.tls;

import java.security.cert.CertificateException;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;
import org.freedonia.bloodhound.worker.modules.common.ServerText;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * For a host whose served chain did not validate: would it validate once the missing
 * intermediate certificate(s) are fetched from the Authority Information Access "CA Issuers" URL,
 * as Chrome does? That is TLS_CERT_CHAIN_INCOMPLETE (MEDIUM) rather than
 * TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN (HIGH) - see TlsDecisionLogic for how the outcomes map
 * to the two rules.
 *
 * <p>Starts from the last certificate CaKeyInspector's trusted-first walk over the served chain
 * could reach and fetches its issuer (via {@link AiaIssuerFetcher}), at most
 * {@link #MAX_FETCHED_CERTIFICATES} levels and {@link #MAX_URLS_PER_CERTIFICATE} URLs per level,
 * all within {@link #TOTAL_BUDGET}. A fetched certificate is used only if it is a CA
 * (basicConstraints) and actually issued the certificate being completed (its subject is that
 * certificate's issuer and its key verifies that certificate's signature); it is only ever an
 * intermediate, never an anchor. "Validates" means exactly what it means in
 * TlsFetcher#isChainTrusted: the completed path is handed to the same default X509TrustManager
 * (same trust store, same PKIX validator and TLS-server checks, same disabled-algorithm
 * constraints), with the authType the handshake would have used. The handshake additionally
 * restricts the chain's signatures to the signature schemes our client offered, which the JDK
 * defaults make no narrower than the disabled-algorithm list.
 *
 * <p>Never fetches for a chain that ends in a self-issued certificate (a self-signed leaf, or a
 * served root the trust store does not hold): there is nothing to fetch. Never throws:
 * {@link #complete} returns null if anything unexpected happens, which TlsDecisionLogic treats as
 * "not checked".
 */
public final class ChainCompleter {

    private static final Logger log = LoggerFactory.getLogger(ChainCompleter.class);

    /** Most missing levels fetched for one host. Public chains have at most two intermediates. */
    static final int MAX_FETCHED_CERTIFICATES = 2;

    /** Most CA Issuers URLs tried for one certificate (CAs publish one; a few list a second). */
    static final int MAX_URLS_PER_CERTIFICATE = 2;

    /**
     * All fetching for one host. Each fetch is also capped at {@link AiaIssuerFetcher#FETCH_DEADLINE},
     * so the at most four fetches cannot run past this; inside TLS_ANALYSIS's 45s per-host budget.
     */
    static final Duration TOTAL_BUDGET = Duration.ofSeconds(8);

    private static final int MAX_ISSUER_CHARS = 256;

    private ChainCompleter() {}

    /**
     * COMPLETED: missing intermediates were fetched and the completed path validates -
     * TLS_CERT_CHAIN_INCOMPLETE. FETCH_FAILED: a fetch that might have completed the chain could
     * not be made (network, timeout, DNS, SSRF check, a temporary HTTP error) - the outcome
     * between the two rules is unknown. Every other outcome is a definite "not an incomplete
     * chain": PATH_BUILT (the served chain reaches a trusted root, so it fails validation for
     * another reason, e.g. an expired certificate), SELF_ISSUED (the chain ends in a self-signed
     * certificate - nothing to fetch), NO_CA_ISSUERS_URL, NOT_COMPLETED (fetched or refused
     * definitively and still no valid path to a trusted root).
     */
    public enum Outcome {
        COMPLETED("completed by fetching the missing intermediate"),
        FETCH_FAILED("missing intermediate could not be fetched"),
        PATH_BUILT("served chain reaches a trusted root"),
        SELF_ISSUED("chain ends in a self-signed certificate"),
        NO_CA_ISSUERS_URL("no usable CA Issuers URL"),
        NOT_COMPLETED("no valid chain to a trusted root after fetching");

        private final String label;

        Outcome(String label) {
            this.label = label;
        }

        /** Fixed wording for evidence. */
        public String label() {
            return label;
        }
    }

    /**
     * missingIssuer: sanitised subject DN of the certificate that was missing - the issuer named
     * by the first certificate whose issuer the server did not send; null when nothing was looked
     * for. servedCertificates: how many certificates the server sent (as captured, capped at
     * CaKeyInspector.MAX_SERVED_CERTIFICATES). fetched: the fetched intermediates that are on the
     * completed path, described (sanitised) for evidence. root: the trust anchor the completed
     * path reaches; null unless COMPLETED. fetchedCertificates: the same intermediates as
     * certificates, for the P-256 CA check - never for evidence. detail: this class's own fixed
     * wording about the last fetch, never server text.
     */
    public record Result(
            Outcome outcome,
            String missingIssuer,
            int servedCertificates,
            List<CaKeyInspector.CaCertificate> fetched,
            CaKeyInspector.CaCertificate root,
            List<X509Certificate> fetchedCertificates,
            String detail) {
        public Result {
            Objects.requireNonNull(outcome, "outcome");
            missingIssuer = missingIssuer == null ? null : ServerText.sanitize(missingIssuer, MAX_ISSUER_CHARS);
            fetched = fetched == null ? List.of() : List.copyOf(fetched);
            fetchedCertificates = fetchedCertificates == null ? List.of() : List.copyOf(fetchedCertificates);
        }
    }

    /**
     * Against the JVM's default trust store with the real fetcher. Null when the trust store
     * cannot be loaded or anything unexpected happens.
     *
     * @param served the chain as the server sent it, leaf first
     * @param authType as the JSSE client passes it to its trust manager - see {@link #authType}
     */
    public static Result complete(List<X509Certificate> served, String authType, AiaIssuerFetcher.Source source) {
        try {
            return complete(served, authType, CaKeyInspector.defaultTrustManager(),
                    CaKeyInspector.defaultTrustAnchors(), source, TOTAL_BUDGET);
        } catch (Exception e) {
            log.debug("chain completion not evaluated: {}", e.toString());
            return null;
        }
    }

    /** trustManager and anchors must describe the same trust store. Null when anything unexpected happens. */
    static Result complete(
            List<X509Certificate> served,
            String authType,
            X509TrustManager trustManager,
            Set<TrustAnchor> anchors,
            AiaIssuerFetcher.Source source,
            Duration budget) {
        try {
            return completeOrThrow(served, authType, trustManager, anchors, source, budget);
        } catch (Exception e) {
            log.debug("chain completion failed: {}", e.toString());
            return null;
        }
    }

    private static Result completeOrThrow(
            List<X509Certificate> servedChain,
            String authType,
            X509TrustManager trustManager,
            Set<TrustAnchor> anchors,
            AiaIssuerFetcher.Source source,
            Duration budget)
            throws Exception {
        if (servedChain == null || servedChain.isEmpty() || servedChain.get(0) == null
                || anchors == null || anchors.isEmpty()) {
            return null;
        }
        List<X509Certificate> served = List.copyOf(servedChain.subList(
                0, Math.min(servedChain.size(), CaKeyInspector.MAX_SERVED_CERTIFICATES)));
        X509Certificate leaf = served.get(0);
        int servedCount = served.size();
        long deadline = System.nanoTime() + budget.toNanos();

        CaKeyInspector.Walk walk = CaKeyInspector.walk(leaf, served, anchors);
        if (walk.anchor() != null) {
            return result(Outcome.PATH_BUILT, null, servedCount, List.of(), null, "no fetch needed");
        }
        List<X509Certificate> pool = new ArrayList<>(served);
        List<X509Certificate> fetched = new ArrayList<>();
        String missingIssuer = null;
        while (true) {
            X509Certificate current = walk.last();
            if (selfIssued(current)) {
                return fetched.isEmpty()
                        ? result(Outcome.SELF_ISSUED, null, servedCount, List.of(), null, "no fetch attempted")
                        : result(Outcome.NOT_COMPLETED, missingIssuer, servedCount, fetched, null,
                                "fetched chain ends in an untrusted self-signed certificate");
            }
            if (missingIssuer == null) {
                missingIssuer = current.getIssuerX500Principal().getName(X500Principal.RFC2253);
            }
            if (fetched.size() >= MAX_FETCHED_CERTIFICATES) {
                return result(Outcome.NOT_COMPLETED, missingIssuer, servedCount, fetched, null,
                        "no trusted root within " + MAX_FETCHED_CERTIFICATES + " fetched certificates");
            }
            List<String> urls = AiaIssuerFetcher.caIssuerUrls(current, MAX_URLS_PER_CERTIFICATE);
            if (urls.isEmpty()) {
                return fetched.isEmpty()
                        ? result(Outcome.NO_CA_ISSUERS_URL, missingIssuer, servedCount, List.of(), null,
                                "certificate has no CA Issuers URL")
                        : result(Outcome.NOT_COMPLETED, missingIssuer, servedCount, fetched, null,
                                "fetched certificate has no CA Issuers URL");
            }
            X509Certificate issuer = null;
            boolean unavailable = false;
            boolean anyRequestable = false;
            String detail = "no fetch attempted";
            for (String url : urls) {
                long remainingNanos = deadline - System.nanoTime();
                if (remainingNanos <= 0) {
                    unavailable = true;
                    detail = "time budget exhausted";
                    break;
                }
                AiaIssuerFetcher.Result response =
                        source.fetch(url, Duration.ofNanos(remainingNanos));
                if (response == null) {
                    unavailable = true;
                    detail = "no response";
                    continue;
                }
                detail = response.reason();
                switch (response.status()) {
                    case OK -> {
                        anyRequestable = true;
                        issuer = issuerAmong(current, response.certificates(), pool);
                        if (issuer == null) {
                            detail = "response holds no CA certificate that issued the certificate";
                        }
                    }
                    case UNAVAILABLE -> {
                        anyRequestable = true;
                        unavailable = true;
                    }
                    case UNUSABLE -> anyRequestable = true;
                    case REFUSED_URL -> {
                        // nothing was requested
                    }
                }
                if (issuer != null) {
                    break;
                }
            }
            if (issuer == null) {
                if (unavailable) {
                    return result(Outcome.FETCH_FAILED, missingIssuer, servedCount, fetched, null, detail);
                }
                if (!anyRequestable && fetched.isEmpty()) {
                    return result(Outcome.NO_CA_ISSUERS_URL, missingIssuer, servedCount, List.of(), null, detail);
                }
                return result(Outcome.NOT_COMPLETED, missingIssuer, servedCount, fetched, null, detail);
            }
            fetched.add(issuer);
            pool.add(issuer);
            walk = CaKeyInspector.walk(leaf, pool, anchors);
            if (walk.anchor() != null) {
                List<X509Certificate> path = new ArrayList<>();
                path.add(leaf);
                path.addAll(walk.intermediates());
                List<X509Certificate> onPath = new ArrayList<>(fetched);
                onPath.retainAll(walk.intermediates());
                try {
                    trustManager.checkServerTrusted(path.toArray(X509Certificate[]::new), authType);
                } catch (CertificateException stillInvalid) {
                    return result(Outcome.NOT_COMPLETED, missingIssuer, servedCount, onPath, null,
                            "completed chain does not validate");
                }
                return new Result(
                        Outcome.COMPLETED,
                        missingIssuer,
                        servedCount,
                        describeAll(onPath),
                        describeAnchor(walk.anchor()),
                        onPath,
                        "fetched");
            }
        }
    }

    /**
     * The JSSE client's authType for this connection: "UNKNOWN" for TLS 1.3 (what
     * CertificateMessage.T13CertificateConsumer passes), otherwise the cipher suite's key exchange
     * name, e.g. "ECDHE_RSA" for TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (what the TLS 1.2 consumer
     * passes). The PKIX validator uses it for the leaf's key-usage check.
     */
    public static String authType(String protocol, String cipherSuite) {
        if ("TLSv1.3".equals(protocol) || cipherSuite == null) {
            return "UNKNOWN";
        }
        String suite = cipherSuite.toUpperCase(Locale.ROOT);
        int with = suite.indexOf("_WITH_");
        if ((suite.startsWith("TLS_") || suite.startsWith("SSL_")) && with > 4) {
            return suite.substring(4, with);
        }
        return "UNKNOWN";
    }

    /** A CA certificate in the response that issued {@code subject}, not already in the pool; null when none. */
    private static X509Certificate issuerAmong(
            X509Certificate subject, List<X509Certificate> candidates, List<X509Certificate> pool) {
        int examined = 0;
        for (X509Certificate candidate : candidates) {
            if (++examined > AiaIssuerFetcher.MAX_CERTIFICATES_PER_RESPONSE) {
                break;
            }
            if (candidate == null || candidate.equals(subject) || pool.contains(candidate)) {
                continue;
            }
            if (candidate.getBasicConstraints() < 0) {
                continue; // not a CA
            }
            if (CaKeyInspector.issuedBy(subject, candidate.getSubjectX500Principal(), candidate.getPublicKey())) {
                return candidate;
            }
        }
        return null;
    }

    private static boolean selfIssued(X509Certificate cert) {
        return cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal());
    }

    private static Result result(
            Outcome outcome,
            String missingIssuer,
            int servedCount,
            List<X509Certificate> fetched,
            TrustAnchor anchor,
            String detail)
            throws Exception {
        return new Result(outcome, missingIssuer, servedCount, describeAll(fetched),
                anchor == null ? null : describeAnchor(anchor), fetched, detail);
    }

    private static List<CaKeyInspector.CaCertificate> describeAll(List<X509Certificate> certs) throws Exception {
        List<CaKeyInspector.CaCertificate> described = new ArrayList<>();
        for (X509Certificate cert : certs) {
            described.add(CaKeyInspector.describe(CaKeyInspector.Role.INTERMEDIATE, cert));
        }
        return described;
    }

    private static CaKeyInspector.CaCertificate describeAnchor(TrustAnchor anchor) throws Exception {
        X509Certificate cert = anchor.getTrustedCert();
        if (cert != null) {
            return CaKeyInspector.describe(CaKeyInspector.Role.ROOT, cert);
        }
        return new CaKeyInspector.CaCertificate(
                CaKeyInspector.Role.ROOT,
                CaKeyInspector.commonName(anchor.getCA()),
                null,
                CaKeyInspector.keyType(anchor.getCAPublicKey()),
                CaKeyInspector.isEcdsaP256(anchor.getCAPublicKey()));
    }
}
