package org.freedonia.bloodhound.worker.modules.tls;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.freedonia.bloodhound.common.findings.Category;
import org.freedonia.bloodhound.common.findings.EcdsaP256CaDistrust;
import org.freedonia.bloodhound.common.findings.RawFinding;
import org.freedonia.bloodhound.common.findings.Severity;

/** Pure interpretation of an already-fetched TlsFetchResult into findings - no network calls, fully unit-testable. */
public final class TlsDecisionLogic {

    private static final long EXPIRING_SOON_DAYS = 30;
    private static final long HSTS_MIN_MAX_AGE_SECONDS = 15_552_000; // 6 months
    private static final long HSTS_PRELOAD_MIN_MAX_AGE_SECONDS = 31_536_000; // 1 year - hstspreload.org's own submission bar
    private static final List<String> WEAK_CIPHER_MARKERS = List.of("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5");
    private static final Pattern MAX_AGE_PATTERN = Pattern.compile("max-age=(\\d+)", Pattern.CASE_INSENSITIVE);
    private static final List<String> WEAK_SIGNATURE_MARKERS = List.of("MD5", "MD2", "SHA1");
    private static final int MIN_RSA_DSA_KEY_BITS = 2048;
    private static final List<String> FORWARD_SECRECY_MARKERS = List.of("ECDHE", "DHE");

    /**
     * Bounded allowlist of major public CA organization names as they
     * commonly appear in issuer DN "O=" fields, mirroring the weak-cipher
     * substring-list approach above. No per-organization-configurable CA
     * allowlist exists in this product yet (a real one would need to be a
     * whole feature of its own), so this is a pragmatic, hardcoded stand-in -
     * a certificate issued by a CA outside this list isn't necessarily
     * malicious, just unusual enough to be worth a human's attention.
     */
    private static final List<String> KNOWN_CA_MARKERS = List.of(
            "let's encrypt",
            "digicert",
            "sectigo",
            "comodo",
            "globalsign",
            "amazon",
            "google trust services",
            "microsoft",
            "godaddy",
            "cpanel",
            "zerossl",
            "entrust",
            "ssl.com",
            "identrust");

    static final String NO_POST_QUANTUM_RULE = "TLS_NO_POST_QUANTUM_KEY_EXCHANGE";
    static final String UNTRUSTED_CHAIN_RULE = "TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN";
    static final String CHAIN_INCOMPLETE_RULE = "TLS_CERT_CHAIN_INCOMPLETE";
    static final String ECDSA_P256_CA_RULE = EcdsaP256CaDistrust.RULE_ID;

    /** Most matching CA certificates listed in one TLS_CERT_CHAIN_ECDSA_P256_CA finding's evidence. */
    static final int MAX_P256_CA_EVIDENCE_ENTRIES = 10;

    private static final LocalDate CHROME_P256_DISTRUST_DATE =
            LocalDate.ofInstant(EcdsaP256CaDistrust.CHROME_DISTRUST_FROM, ZoneOffset.UTC);
    /** "15 March 2027". */
    private static final String CHROME_P256_DISTRUST_DATE_TEXT =
            CHROME_P256_DISTRUST_DATE.format(DateTimeFormatter.ofPattern("d MMMM uuuu", Locale.ENGLISH));

    private TlsDecisionLogic() {}

    /**
     * findings plus the rules this host could not be evaluated for this run - see
     * {@link org.freedonia.bloodhound.common.scanmodule.UnevaluatedRules#BY_HOST_METADATA_KEY}.
     */
    public record Evaluation(List<RawFinding> findings, Set<String> unevaluatedRules) {}

    public static List<RawFinding> decide(String hostname, TlsFetchResult r, Instant now) {
        return evaluate(hostname, r, now).findings();
    }

    public static Evaluation evaluate(String hostname, TlsFetchResult r, Instant now) {
        List<RawFinding> findings = new ArrayList<>();
        Set<String> unevaluated = new TreeSet<>();

        if (r.certNotAfter() != null) {
            if (r.certNotAfter().isBefore(now)) {
                findings.add(finding(
                        "TLS_CERT_EXPIRED", Severity.CRITICAL, hostname, Map.of("notAfter", r.certNotAfter().toString())));
            } else if (r.certNotAfter().isBefore(now.plus(EXPIRING_SOON_DAYS, ChronoUnit.DAYS))) {
                findings.add(finding(
                        "TLS_CERT_EXPIRING_SOON", Severity.MEDIUM, hostname, Map.of("notAfter", r.certNotAfter().toString())));
            }
        }

        if (!r.chainTrusted()) {
            untrustedOrIncompleteChain(hostname, r, findings, unevaluated);
        }

        // "<host>: <protocol>" (the cookie rules' "<host>: <name>" convention), not the bare protocol
        // name this used to emit: findings dedupe on (rule, affected_asset) per target, so with the
        // hostname only in evidence, a second host in the same target supporting TLSv1 was silently
        // dropped as a duplicate of the first. Went unnoticed because the rule had never fired at all
        // until the probe itself was fixed (see LegacyTlsProbeSupport).
        if (r.sslv3Supported()) {
            findings.add(legacyProtocol(hostname, "SSLv3"));
            // POODLE (CVE-2014-3566) exploits SSLv3's own CBC-mode padding design directly - there
            // is no patch for this short of disabling SSLv3 entirely, so the protocol being
            // reachable at all (independent of which cipher suite actually gets negotiated) is
            // sufficient to conclude vulnerability, matching every major scanner's own treatment of
            // this specific named CVE. A distinct, explicitly-named finding (not just folded into
            // the generic legacy-protocol one above) closes a real gap found comparing this module
            // against Qualys SSL Labs/testssl.sh: a security team searching for "POODLE" by name
            // would otherwise find nothing here even though the exact same signal already exists.
            findings.add(finding("TLS_POODLE_VULNERABLE", Severity.CRITICAL, hostname, Map.of()));
        }
        if (r.tls1Supported()) {
            findings.add(legacyProtocol(hostname, "TLSv1"));
        }
        if (r.tls11Supported()) {
            findings.add(legacyProtocol(hostname, "TLSv1.1"));
        }

        // Positive-signal gap closed by a rules-comparison audit against Qualys SSL Labs (which caps
        // its grade at A- without TLS1.3): absence of any legacy-protocol finding above could mean
        // either "modern and clean" or "we never checked" - this makes that distinction explicit
        // rather than leaving it to be inferred from silence.
        if (!r.tls13Supported()) {
            findings.add(finding("TLS_1_3_NOT_SUPPORTED", Severity.LOW, hostname, Map.of()));
        }

        // Only asked of TLS 1.3 hosts (the others already have TLS_1_3_NOT_SUPPORTED). An
        // inconclusive probe, or one that was not run, leaves any open finding as it is rather
        // than resolving it.
        if (r.tls13Supported()) {
            PostQuantumKeyExchangeProbe.Result pq = r.postQuantumKeyExchange();
            if (pq != null && pq.status() == PostQuantumKeyExchangeProbe.Status.NOT_SUPPORTED) {
                findings.add(finding(
                        NO_POST_QUANTUM_RULE,
                        Severity.MEDIUM,
                        hostname,
                        Map.of(
                                "groupsOffered", PostQuantumKeyExchangeProbe.OFFERED_GROUP_NAMES,
                                "alertReceived", pq.alert() == null ? "unknown" : pq.alert())));
            } else if (pq == null || pq.status() != PostQuantumKeyExchangeProbe.Status.SUPPORTED) {
                unevaluated.add(NO_POST_QUANTUM_RULE);
            }
        }

        // Only evaluated when a protocol/cipher was actually captured (skipped for the weak-suite-
        // only path, where both are null) - and never for TLS1.3, whose own cipher suite names
        // (e.g. TLS_AES_128_GCM_SHA256) never encode a key-exchange algorithm at all, since every
        // TLS1.3 suite is inherently forward-secret by design. For 1.2 and earlier, the *server's*
        // choice from this client's offer (which includes both ECDHE/DHE and plain RSA/DH suites)
        // is a direct signal of what it prefers/requires - same reasoning WeakCipherProbe's own
        // javadoc gives for treating a modern client's negotiated suite as meaningful evidence.
        if (r.cipherSuite() != null
                && !"TLSv1.3".equals(r.negotiatedProtocol())
                && FORWARD_SECRECY_MARKERS.stream().noneMatch(r.cipherSuite().toUpperCase(Locale.ROOT)::contains)) {
            findings.add(finding(
                    "TLS_NO_FORWARD_SECRECY", Severity.MEDIUM, hostname, Map.of("cipherSuite", r.cipherSuite())));
        }

        // Two sources, one finding: the suite our own (strong-only) client negotiated can only be
        // weak if the server has nothing better; the WeakCipherProbe result is the direct test of
        // "will it accept a weak one if offered" and is what actually fires in practice - see
        // WeakCipherProbe for why the first check alone had never fired.
        if (r.weakCipherNegotiated() != null) {
            findings.add(finding(
                    "TLS_WEAK_CIPHER_SUITE",
                    Severity.MEDIUM,
                    hostname,
                    Map.of("cipherSuite", r.weakCipherNegotiated(), "offeredOnlyWeakSuites", true)));
        } else if (r.cipherSuite() != null && isWeakCipher(r.cipherSuite())) {
            findings.add(finding(
                    "TLS_WEAK_CIPHER_SUITE", Severity.MEDIUM, hostname, Map.of("cipherSuite", r.cipherSuite())));
        }

        if (r.httpsReachable()) {
            findings.addAll(hstsFindings(hostname, r.hstsHeaderValue(), r.hstsPreloadListStatus()));
        }

        if (r.certDnsNames() != null && !r.certDnsNames().isEmpty() && !certCovers(hostname, r.certDnsNames())) {
            findings.add(finding(
                    "TLS_CERT_HOSTNAME_MISMATCH",
                    Severity.HIGH,
                    hostname,
                    Map.of("hostname", hostname, "certificateNames", r.certDnsNames())));
        }

        // A rules-parity review found this rule_id's name overclaims: it is an issuer-allowlist
        // heuristic (isKnownIssuer checks the issuer DN against a short hardcoded list of major
        // public CA name substrings), not a Certificate Transparency log lookup - no CT log is
        // ever consulted here. The title/description below already describe it honestly
        // ("unrecognized CA", "outside a curated list") with no CT framing, which is the part a
        // user actually sees - renaming the bare rule_id itself was deliberately not done, since
        // it is this finding's identity (findings.rule_id, the per-org rule-disable override
        // table, and every historical/trend row already use it) and a rename would orphan all of
        // that for a cosmetic fix. Left as a known naming quirk.
        if (r.certIssuer() != null && !isKnownIssuer(r.certIssuer())) {
            findings.add(finding(
                    "TLS_CT_UNEXPECTED_ISSUER", Severity.MEDIUM, hostname, Map.of("issuer", r.certIssuer())));
        }

        if (r.certSignatureAlgorithm() != null && isWeakSignatureAlgorithm(r.certSignatureAlgorithm())) {
            findings.add(finding(
                    "TLS_CERT_SIGNATURE_ALGORITHM_WEAK",
                    Severity.HIGH,
                    hostname,
                    Map.of("signatureAlgorithm", r.certSignatureAlgorithm())));
        }

        if (isKeyTooShort(r.certPublicKeyAlgorithm(), r.certPublicKeyBits())) {
            findings.add(finding(
                    "TLS_CERT_KEY_TOO_SHORT",
                    Severity.HIGH,
                    hostname,
                    Map.of("publicKeyAlgorithm", r.certPublicKeyAlgorithm(), "publicKeyBits", r.certPublicKeyBits())));
        }

        // No captured chain (the weak-suite-only path) or a chain that could not be inspected:
        // not evaluated, so an open finding is kept rather than resolved. The catch is belt and
        // braces - the chain is server-chosen, and no part of it may fail the host's other rules.
        if (r.caCertificateKeys() == null) {
            unevaluated.add(ECDSA_P256_CA_RULE);
        } else {
            try {
                RawFinding p256 = ecdsaP256CaFinding(hostname, r.caCertificateKeys(), now);
                if (p256 != null) {
                    findings.add(p256);
                }
            } catch (RuntimeException e) {
                unevaluated.add(ECDSA_P256_CA_RULE);
            }
        }

        return new Evaluation(findings, Set.copyOf(unevaluated));
    }

    /**
     * A chain the default trust store rejected is one of two findings, never both, decided by
     * ChainCompleter:
     *
     * <ul>
     *   <li>COMPLETED - fetching the missing intermediate(s) from the AIA CA Issuers URL gives a
     *       chain that validates: TLS_CERT_CHAIN_INCOMPLETE (MEDIUM) only.
     *   <li>FETCH_FAILED, or the check did not run (null) - unknown which of the two it is:
     *       TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN fires (the chain as served does not validate,
     *       which is true either way), and TLS_CERT_CHAIN_INCOMPLETE is marked unevaluated so an
     *       open incomplete-chain finding is kept rather than resolved and later re-created. A
     *       host is therefore never left with neither finding open; it has both only while the
     *       fetch keeps failing for a host already reported incomplete, and the first scan whose
     *       fetch succeeds (or fails definitively) resolves one of them.
     *   <li>Anything else (self-signed, no CA Issuers URL, fetched and still invalid, or the
     *       served chain already reaches a root) - TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN, and
     *       TLS_CERT_CHAIN_INCOMPLETE is evaluated (an open one resolves).
     * </ul>
     *
     * A trusted chain is evaluated for both and fires neither.
     */
    private static void untrustedOrIncompleteChain(
            String hostname, TlsFetchResult r, List<RawFinding> findings, Set<String> unevaluated) {
        ChainCompleter.Result completion = r.chainCompletion();
        if (completion != null && completion.outcome() == ChainCompleter.Outcome.COMPLETED) {
            try {
                findings.add(chainIncompleteFinding(hostname, completion));
                return;
            } catch (RuntimeException e) {
                completion = null; // treated as not checked, below
            }
        }
        // issuer/certificateNames come off the leaf cert captured by the permissive handshake,
        // independent of chainTrusted (a separate default-trust-store connection) - populated in
        // every real fetch. Previously shipped as Map.of() - a HIGH finding with no issuer/chain
        // detail wasn't actionable from the UI.
        findings.add(finding(
                UNTRUSTED_CHAIN_RULE,
                Severity.HIGH,
                hostname,
                Map.of(
                        "issuer", r.certIssuer() == null ? "unknown" : r.certIssuer(),
                        "certificateNames", r.certDnsNames() == null ? List.of() : r.certDnsNames(),
                        "missingIntermediateCheck",
                        completion == null ? "not checked" : completion.outcome().label())));
        if (completion == null || completion.outcome() == ChainCompleter.Outcome.FETCH_FAILED) {
            unevaluated.add(CHAIN_INCOMPLETE_RULE);
        }
    }

    /**
     * TLS_CERT_CHAIN_INCOMPLETE. Every certificate-derived string is already sanitised
     * (ChainCompleter.Result, CaKeyInspector.CaCertificate). The AIA URL itself is not reported.
     */
    static RawFinding chainIncompleteFinding(String hostname, ChainCompleter.Result completion) {
        List<Map<String, Object>> fetched = completion.fetched().stream()
                .map(ca -> Map.<String, Object>of(
                        "commonName", ca.commonName(), "sha256Fingerprint", ca.sha256Fingerprint()))
                .toList();
        CaKeyInspector.CaCertificate root = completion.root();
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("missingIssuer", completion.missingIssuer() == null ? "unknown" : completion.missingIssuer());
        evidence.put("servedCertificateCount", completion.servedCertificates());
        evidence.put("fetchedIntermediates", fetched);
        evidence.put("root", root == null
                ? Map.of("commonName", "unknown", "sha256Fingerprint", "unknown")
                : Map.of("commonName", root.commonName(), "sha256Fingerprint", root.sha256Fingerprint()));

        int served = completion.servedCertificates();
        String missing = completion.fetched().isEmpty()
                ? "the intermediate certificate"
                : completion.fetched().size() == 1
                        ? "the intermediate certificate \"" + completion.fetched().get(0).commonName() + "\""
                        : completion.fetched().size() + " intermediate certificates (\""
                                + completion.fetched().get(0).commonName() + "\" and more)";
        String description = "The certificate for this host is valid and publicly trusted, but the server does not "
                + "send the intermediate certificate(s) that link it to the trusted root"
                + (root == null ? "" : " \"" + root.commonName() + "\"") + ": it sends " + served
                + (served == 1 ? " certificate" : " certificates") + " and leaves out " + missing + ". Browsers such "
                + "as Chrome usually cope by fetching the missing certificate themselves, but API clients, "
                + "command-line tools (curl, OpenSSL), many mobile apps and other software do not, and fail to "
                + "connect. Configure the server or load balancer to serve the full chain - the certificate "
                + "followed by its intermediates, which the CA supplies as a bundle.";
        String[] copy = COPY.get(CHAIN_INCOMPLETE_RULE);
        return new RawFinding(
                CHAIN_INCOMPLETE_RULE, Severity.MEDIUM, Category.TLS, copy[0], description, hostname, evidence);
    }

    /**
     * TLS_CERT_CHAIN_ECDSA_P256_CA: per the Chrome Security Team's announcement of 3 December
     * 2026, Chrome stops trusting CA certificates whose own key is ECDSA P-256 from
     * {@link EcdsaP256CaDistrust#CHROME_DISTRUST_FROM}. Any such CA in the path (served
     * intermediates and roots, plus the unserved root the path was built to) fires it; the leaf's
     * own key never does. HIGH before the deadline, CRITICAL from it. Null when no CA matches.
     */
    static RawFinding ecdsaP256CaFinding(String hostname, CaKeyInspector.Result keys, Instant now) {
        List<CaKeyInspector.CaCertificate> matches = keys.caCertificates().stream()
                .filter(CaKeyInspector.CaCertificate::ecdsaP256)
                .toList();
        if (matches.isEmpty()) {
            return null;
        }
        boolean distrusted = EcdsaP256CaDistrust.distrustedAt(now);
        List<Map<String, Object>> listed = matches.stream()
                .limit(MAX_P256_CA_EVIDENCE_ENTRIES)
                .map(ca -> Map.<String, Object>of(
                        "role", ca.role().label(),
                        "commonName", ca.commonName(),
                        "sha256Fingerprint", ca.sha256Fingerprint()))
                .toList();
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("chromeDistrustDate", CHROME_P256_DISTRUST_DATE.toString());
        evidence.put("caCertificates", listed);
        evidence.put("pathToTrustedRootBuilt", keys.pathToTrustedRootBuilt());

        CaKeyInspector.CaCertificate first = matches.get(0);
        String which = first.role().label() + " CA \"" + first.commonName() + "\""
                + (matches.size() > 1 ? " and " + (matches.size() - 1) + " more" : "");
        String title;
        String description;
        if (distrusted) {
            title = "Certificate chain is no longer trusted by Chrome (ECDSA P-256 CA key)";
            description = "This host's certificate chains through a certificate authority whose own key is ECDSA "
                    + "P-256 (" + which + "), so it is no longer trusted by Chrome: following the Chrome Security "
                    + "Team's announcement of 3 December 2026, Chrome has stopped trusting P-256 CA keys since "
                    + CHROME_P256_DISTRUST_DATE_TEXT + ". Chrome users see a full-page security warning instead "
                    + "of this site until it serves a certificate from a CA without a P-256 key. The site's own "
                    + "(leaf) key is not the problem; the CA certificates in its chain are.";
        } else {
            title = "Certificate chain will stop being trusted by Chrome on " + CHROME_P256_DISTRUST_DATE_TEXT
                    + " (ECDSA P-256 CA key)";
            description = "This host's certificate chains through a certificate authority whose own key is ECDSA "
                    + "P-256 (" + which + "), so it will stop being trusted by Chrome on "
                    + CHROME_P256_DISTRUST_DATE_TEXT + ": following the Chrome Security Team's announcement of 3 "
                    + "December 2026, Chrome stops trusting P-256 CA keys from that date. From then on Chrome users "
                    + "will see a full-page security warning instead of this site until it serves a certificate "
                    + "from a CA without a P-256 key. The site's own (leaf) key is not the problem; the CA "
                    + "certificates in its chain are.";
        }
        return new RawFinding(
                ECDSA_P256_CA_RULE,
                distrusted ? Severity.CRITICAL : Severity.HIGH,
                Category.TLS,
                title,
                description,
                hostname,
                evidence);
    }

    static boolean isWeakSignatureAlgorithm(String sigAlgName) {
        String upper = sigAlgName.toUpperCase(Locale.ROOT);
        return WEAK_SIGNATURE_MARKERS.stream().anyMatch(upper::contains);
    }

    /** Only RSA/DSA are evaluated against a fixed bit-length floor - see TlsFetcher's own javadoc on why an EC key's strength isn't comparable the same way. */
    static boolean isKeyTooShort(String publicKeyAlgorithm, Integer publicKeyBits) {
        if (publicKeyBits == null || publicKeyAlgorithm == null) {
            return false;
        }
        return ("RSA".equals(publicKeyAlgorithm) || "DSA".equals(publicKeyAlgorithm)) && publicKeyBits < MIN_RSA_DSA_KEY_BITS;
    }

    private static RawFinding legacyProtocol(String hostname, String protocol) {
        return finding(
                "TLS_WEAK_PROTOCOL_SUPPORTED",
                Severity.HIGH,
                hostname + ": " + protocol,
                Map.of("hostname", hostname, "protocol", protocol));
    }

    /**
     * RFC 6125 matching as browsers do it: exact match, or a wildcard whose single {@code *} is
     * the entire left-most label matching exactly one label ({@code *.example.com} covers
     * {@code a.example.com} but not {@code a.b.example.com} or {@code example.com}).
     */
    static boolean certCovers(String hostname, List<String> certNames) {
        String host = hostname.toLowerCase(Locale.ROOT);
        for (String name : certNames) {
            if (name.equals(host)) {
                return true;
            }
            if (name.startsWith("*.")) {
                String suffix = name.substring(1); // ".example.com"
                int firstDot = host.indexOf('.');
                if (firstDot > 0 && host.substring(firstDot).equals(suffix)) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean isKnownIssuer(String issuerDn) {
        String lower = issuerDn.toLowerCase(Locale.ROOT);
        return KNOWN_CA_MARKERS.stream().anyMatch(lower::contains);
    }

    private static List<RawFinding> hstsFindings(String hostname, String hstsHeaderValue, String preloadListStatus) {
        if (hstsHeaderValue == null) {
            return List.of(finding("TLS_NO_HSTS", Severity.MEDIUM, hostname, Map.of()));
        }
        List<RawFinding> findings = new ArrayList<>();
        long maxAge = parseMaxAge(hstsHeaderValue);
        String lower = hstsHeaderValue.toLowerCase(Locale.ROOT);
        boolean includesSubDomains = lower.contains("includesubdomains");
        if (maxAge < HSTS_MIN_MAX_AGE_SECONDS || !includesSubDomains) {
            findings.add(finding("TLS_HSTS_SHORT_MAX_AGE", Severity.LOW, hostname, Map.of("header", hstsHeaderValue)));
        }
        // A separate, stricter bar than the one above: hstspreload.org (the source of every
        // browser's built-in HSTS preload list) requires max-age >= 1 year (not the 6 months
        // checked above) plus includeSubDomains before it will even accept a submission. A site
        // that adds the "preload" token without actually meeting that bar gets neither a
        // TLS_HSTS_SHORT_MAX_AGE finding (it can clear the 6-month bar while still missing the
        // 1-year one) nor any real protection from the token - it's a false signal of readiness,
        // most often left over from a policy that was strong enough for preload once and has since
        // been weakened without removing the token. Confirmed live: github.com actually sends
        // "max-age=31536000; includeSubdomains; preload" (exactly at the eligible bar, no finding);
        // none of our other tracked targets send the preload token at all.
        if (lower.contains("preload") && (maxAge < HSTS_PRELOAD_MIN_MAX_AGE_SECONDS || !includesSubDomains)) {
            findings.add(finding(
                    "TLS_HSTS_PRELOAD_NOT_ELIGIBLE", Severity.LOW, hostname, Map.of("header", hstsHeaderValue)));
        }
        // Orthogonal to the eligibility check above: a site can technically clear hstspreload.org's
        // submission bar (or have cleared it once) without ever actually being on the real list
        // browsers ship - or have been removed from it since. The header's own claims say nothing
        // about this; only hstspreload.org's own status API does. preloadListStatus is null whenever
        // the header has no preload token at all (never queried) or the lookup itself failed - either
        // way, silence, not a finding, matching this codebase's own best-effort-signal precedent.
        if (lower.contains("preload") && preloadListStatus != null && !"preloaded".equals(preloadListStatus)) {
            findings.add(finding(
                    "TLS_HSTS_NOT_ON_PRELOAD_LIST",
                    Severity.LOW,
                    hostname,
                    Map.of("header", hstsHeaderValue, "preloadListStatus", preloadListStatus)));
        }
        return findings;
    }

    static long parseMaxAge(String hstsHeaderValue) {
        Matcher matcher = MAX_AGE_PATTERN.matcher(hstsHeaderValue);
        return matcher.find() ? Long.parseLong(matcher.group(1)) : 0;
    }

    static boolean isWeakCipher(String cipherSuite) {
        String upper = cipherSuite.toUpperCase(Locale.ROOT);
        return WEAK_CIPHER_MARKERS.stream().anyMatch(upper::contains);
    }

    private static RawFinding finding(String ruleId, Severity severity, String asset, Map<String, Object> evidence) {
        String[] copy = COPY.get(ruleId);
        return new RawFinding(ruleId, severity, Category.TLS, copy[0], copy[1], asset, evidence);
    }

    private static final Map<String, String[]> COPY = Map.ofEntries(
            Map.entry("TLS_CERT_EXPIRED",
                    new String[] {"TLS certificate expired", "The certificate presented for this host has already expired."}),
            Map.entry("TLS_CERT_EXPIRING_SOON",
                    new String[] {
                        "TLS certificate expiring soon", "The certificate presented for this host expires within 30 days."
                    }),
            Map.entry("TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN",
                    new String[] {
                        "Untrusted or self-signed TLS certificate chain",
                        "The certificate chain does not validate against a public trust root."
                    }),
            Map.entry(CHAIN_INCOMPLETE_RULE,
                    new String[] {
                        "Incomplete certificate chain: server does not send the intermediate certificate",
                        "The certificate for this host is valid and publicly trusted, but the server does not send "
                                + "the intermediate certificate(s) that link it to the trusted root. Browsers such as "
                                + "Chrome usually cope by fetching the missing certificate themselves, but API clients, "
                                + "command-line tools, many mobile apps and other software do not, and fail to connect."
                    }),
            Map.entry("TLS_WEAK_PROTOCOL_SUPPORTED",
                    new String[] {"Legacy TLS protocol supported", "The server accepted a handshake using a deprecated TLS protocol version."}),
            Map.entry("TLS_POODLE_VULNERABLE",
                    new String[] {
                        "Vulnerable to POODLE (CVE-2014-3566)",
                        "This server still accepts SSLv3, whose CBC-mode cipher suites have a padding "
                                + "design flaw with no fix short of disabling the protocol entirely - an "
                                + "attacker able to intercept and manipulate traffic (e.g. on a shared network) "
                                + "can use repeated padding-oracle requests to decrypt small amounts of "
                                + "plaintext, such as session cookies, one byte at a time."
                    }),
            Map.entry("TLS_WEAK_CIPHER_SUITE",
                    new String[] {
                        "Weak TLS cipher suite accepted",
                        "The server is willing to negotiate a cipher suite using a known-weak algorithm (RC4, DES/3DES, "
                                + "export-grade, NULL encryption, or anonymous key exchange) when a client offers it."
                    }),
            Map.entry("TLS_NO_HSTS",
                    new String[] {"Missing HSTS header", "The response has no Strict-Transport-Security header."}),
            Map.entry("TLS_HSTS_SHORT_MAX_AGE",
                    new String[] {
                        "Weak HSTS policy",
                        "The Strict-Transport-Security header's max-age is under 6 months and/or missing includeSubDomains."
                    }),
            Map.entry("TLS_HSTS_PRELOAD_NOT_ELIGIBLE",
                    new String[] {
                        "HSTS preload token present without meeting preload requirements",
                        "The Strict-Transport-Security header includes the preload token, but hstspreload.org "
                                + "(the source of every browser's built-in preload list) requires max-age of at least "
                                + "1 year and includeSubDomains before it will accept a submission. The token gives a "
                                + "false sense of protection: browsers ignore it entirely unless the site is actually "
                                + "on the list, and it won't be while the underlying policy is this weak."
                    }),
            Map.entry("TLS_CERT_HOSTNAME_MISMATCH",
                    new String[] {
                        "TLS certificate does not match hostname",
                        "The certificate presented for this host is not valid for its name - none of its Subject "
                                + "Alternative Names cover it. Every browser and API client will refuse the connection "
                                + "(or users will be trained to click through warnings); the host is typically serving "
                                + "another site's certificate through a shared load balancer or a copy-pasted config."
                    }),
            Map.entry("TLS_CT_UNEXPECTED_ISSUER",
                    new String[] {
                        "Certificate issued by an unrecognized CA",
                        "The presented certificate was issued by a Certificate Authority outside a curated list of "
                                + "major, well-known public CAs. This can be entirely legitimate, but is also a "
                                + "pattern seen with MITM interception, phishing infrastructure impersonating this "
                                + "domain, or a misconfigured issuance pipeline - worth a human review."
                    }),
            Map.entry("TLS_CERT_SIGNATURE_ALGORITHM_WEAK",
                    new String[] {
                        "Certificate signed with a weak signature algorithm",
                        "The certificate is signed using MD5 or SHA-1, both of which are cryptographically broken "
                                + "for signature purposes and are no longer trusted by modern browsers - a "
                                + "forged certificate with a colliding signature is feasible for an attacker with "
                                + "sufficient resources."
                    }),
            Map.entry("TLS_CERT_KEY_TOO_SHORT",
                    new String[] {
                        "Certificate public key too short",
                        "The certificate's RSA/DSA public key is under 2048 bits, below the minimum modern CAs and "
                                + "browsers require - a key this size is within range of being factored, undermining "
                                + "every guarantee the certificate is meant to provide."
                    }),
            Map.entry("TLS_1_3_NOT_SUPPORTED",
                    new String[] {
                        "TLS 1.3 not supported",
                        "This host does not negotiate TLS 1.3, the current protocol version. Qualys SSL Labs caps "
                                + "its grade at A- for a server missing it - every supported connection is still "
                                + "using an older protocol generation, with weaker default cipher/handshake choices "
                                + "and strictly more historical attack surface than 1.3 was designed to remove."
                    }),
            Map.entry(NO_POST_QUANTUM_RULE,
                    new String[] {
                        "No post-quantum key exchange",
                        "This host supports TLS 1.3 but rejected every hybrid post-quantum key-exchange group "
                                + "(X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). Its sessions rely on "
                                + "classical key exchange alone, so traffic recorded today could be decrypted later "
                                + "once a large enough quantum computer exists (\"harvest now, decrypt later\")."
                    }),
            Map.entry("TLS_NO_FORWARD_SECRECY",
                    new String[] {
                        "No forward secrecy",
                        "The negotiated cipher suite does not use an ephemeral (ECDHE/DHE) key exchange, meaning "
                                + "this connection's session key is derived from the server's long-term private key "
                                + "rather than a fresh per-session one. If that private key is ever compromised, "
                                + "every past session recorded by an eavesdropper (not just future ones) can be "
                                + "decrypted retroactively - the exact property forward secrecy exists to prevent."
                    }),
            Map.entry("TLS_HSTS_NOT_ON_PRELOAD_LIST",
                    new String[] {
                        "HSTS preload token present but domain is not on the real preload list",
                        "The Strict-Transport-Security header includes the preload token, but hstspreload.org's own "
                                + "status API confirms this domain is not actually included in the list browsers "
                                + "ship (it may never have been submitted, or may have since been removed). Unlike "
                                + "TLS_HSTS_PRELOAD_NOT_ELIGIBLE (which checks whether the header's own values meet "
                                + "the submission bar), this checks the real-world outcome: browsers give this site "
                                + "no preload protection regardless of how the header reads."
                    }));
}
