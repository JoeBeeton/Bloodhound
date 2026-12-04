package org.freedonia.bloodhound.worker.ruleit;

import java.util.List;

/** Bare hostnames. A name that already contains a port makes exposure alt-port URLs invalid. */
public final class FixtureHosts {

    public static final String HEADERS_MISSING = "headers-missing.bh.test";
    public static final String HEADERS_CSP = "headers-csp.bh.test";
    /** Same-host hop that sets a cookie, then a redirect to HEADERS_CSP - another host. */
    public static final String HEADERS_REDIRECT = "headers-redirect.bh.test";
    /** Answers 503 to everything over HTTPS: not gradeable this run. */
    public static final String HEADERS_DOWN = "headers-down.bh.test";
    public static final String EXPOSURE = "exposure.bh.test";
    public static final String EXPOSURE_INDEX = "exposure-index.bh.test";
    /** SPA catch-all: 200 with the same shell for every path; real exposures only at later candidate paths. */
    public static final String EXPOSURE_CATCHALL = "exposure-catchall.bh.test";
    /** Redirects every path to EXPOSURE - another host. */
    public static final String EXPOSURE_REDIRECT = "exposure-redirect.bh.test";
    public static final String DOCS = "docs.bh.test";
    /** Redirects every path to DOCS - another host. Its documents must not be harvested under this one. */
    public static final String DOCS_REDIRECT = "docs-redirect.bh.test";
    /** {@code /} is a 301 carrying its own Server banner, to HEADERS_MISSING (Apache) - another host. */
    public static final String TECH_REDIRECT = "tech-redirect.bh.test";
    public static final String TLS_BAD = "tls-bad.bh.test";
    public static final String TLS_SOON = "tls-soon.bh.test";
    /** Leaf issued straight from an ECDSA P-256 root that is in the fixture trust store but never served. */
    public static final String TLS_P256_CA = "tls-p256ca.bh.test";
    /**
     * Leaf issued by an intermediate (issued by the trusted fixture CA) that the server does not send;
     * the leaf's AIA CA Issuers URL points at {@link #AIA}, which serves the intermediate over HTTP.
     */
    public static final String TLS_INCOMPLETE = "tls-incomplete.bh.test";
    /** Plain-HTTP AIA "CA Issuers" host for TLS_INCOMPLETE. Never scanned itself; listed so it resolves and is allowlisted. */
    public static final String AIA = "aia.bh.test";
    public static final String TLS_HSTS_NONE = "tls-hsts-none.bh.test";
    public static final String TLS_HSTS_SHORT = "tls-hsts-short.bh.test";
    public static final String TLS_HSTS_PRELOAD = "tls-hsts-preload.bh.test";
    public static final String PORTS_ONE = "ports-one.bh.test";
    public static final String PORTS_MANY = "ports-many.bh.test";

    /** DNS-only zones. Not on the SSRF allowlist and not on the trusted certificate. */
    public static final String DNS_ABSENT = "absent.bh.test";
    public static final String DNS_BADMAIL = "badmail.bh.test";
    public static final String DNS_AXFR = "axfr.bh.test";
    public static final String DNS_LAME = "lame.bh.test";

    /** Typosquat root. Must stay unresolved so the SSRF check treats it as an unknown host. */
    public static final String TYPOSQUAT_ROOT = "brand.test";
    /** First TLD swap PermutationGenerator emits for a {@code .test} root. */
    public static final String TYPOSQUAT_CANDIDATE = "brand.net";

    public static final List<String> SCANNED = List.of(
            HEADERS_MISSING,
            HEADERS_CSP,
            HEADERS_REDIRECT,
            HEADERS_DOWN,
            EXPOSURE,
            EXPOSURE_INDEX,
            EXPOSURE_CATCHALL,
            EXPOSURE_REDIRECT,
            DOCS,
            DOCS_REDIRECT,
            TECH_REDIRECT,
            TLS_BAD,
            TLS_SOON,
            TLS_P256_CA,
            TLS_INCOMPLETE,
            AIA,
            TLS_HSTS_NONE,
            TLS_HSTS_SHORT,
            TLS_HSTS_PRELOAD,
            PORTS_ONE,
            PORTS_MANY);

    /** Every host HttpClient will open over HTTPS except the three that carry their own certificates. */
    public static final List<String> GOOD_CERT_NAMES = List.of(
            HEADERS_MISSING,
            HEADERS_CSP,
            HEADERS_REDIRECT,
            HEADERS_DOWN,
            EXPOSURE,
            EXPOSURE_INDEX,
            EXPOSURE_CATCHALL,
            EXPOSURE_REDIRECT,
            DOCS,
            DOCS_REDIRECT,
            TECH_REDIRECT,
            TLS_HSTS_NONE,
            TLS_HSTS_SHORT,
            TLS_HSTS_PRELOAD,
            PORTS_ONE,
            PORTS_MANY);

    private FixtureHosts() {}
}
