package org.freedonia.bloodhound.common.findings;

import java.time.Instant;

/**
 * TLS_CERT_CHAIN_ECDSA_P256_CA: a host whose certificate path contains a CA certificate with an
 * ECDSA P-256 key. Per the Chrome Security Team's announcement of 3 December 2026, Chrome stops
 * trusting such CA keys from {@link #CHROME_DISTRUST_FROM} and shows a full-page interstitial.
 * Shared because the worker sets the finding's severity from it and central-server's TLS grade
 * changes at the same moment.
 */
public final class EcdsaP256CaDistrust {

    public static final String RULE_ID = "TLS_CERT_CHAIN_ECDSA_P256_CA";

    /** The first instant Chrome no longer trusts ECDSA P-256 CA keys: 15 March 2027, 00:00 UTC. */
    public static final Instant CHROME_DISTRUST_FROM = Instant.parse("2027-03-15T00:00:00Z");

    private EcdsaP256CaDistrust() {}

    /** True from {@link #CHROME_DISTRUST_FROM} on. */
    public static boolean distrustedAt(Instant at) {
        return !at.isBefore(CHROME_DISTRUST_FROM);
    }
}
