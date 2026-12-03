package org.freedonia.bloodhound.common.scanmodule;

import java.util.List;

/**
 * The per-host post-quantum key-exchange status TLS_ANALYSIS reports in
 * {@link ModuleResult#rawMetadata()}, shared by the worker (which writes it) and central-server
 * (which stores it for the post-quantum readiness view). Findings alone cannot answer "what share
 * of my hosts is ready": TLS_NO_POST_QUANTUM_KEY_EXCHANGE only records the hosts that failed, so
 * this also records the ones that passed, or could not be asked.
 *
 * <p>Shape: {@code {"postQuantumByHost": {"<hostname>": {"status": "<Status>", "group": "<name>"}}}},
 * with {@code group} present only for {@link Status#SUPPORTED}. Hosts whose TLS fetch failed, or
 * that only answered the weak-suite-only probe, are not listed. central-server treats every part
 * of this as untrusted input.
 */
public final class PostQuantumByHost {

    /** rawMetadata key: a map of hostname to a {@link #STATUS_KEY}/{@link #GROUP_KEY} map. */
    public static final String METADATA_KEY = "postQuantumByHost";

    public static final String STATUS_KEY = "status";
    public static final String GROUP_KEY = "group";

    public enum Status {
        /** A hybrid ML-KEM group was selected - {@link #GROUP_KEY} names it. */
        SUPPORTED,
        /** TLS 1.3, but every hybrid group was rejected (TLS_NO_POST_QUANTUM_KEY_EXCHANGE). */
        NOT_SUPPORTED,
        /** Reachable over TLS, but without TLS 1.3, so it cannot do post-quantum key exchange. */
        NO_TLS13,
        /** The probe was inconclusive or was not run. */
        UNKNOWN
    }

    /** The hybrid groups the worker's probe offers - the only values {@link #GROUP_KEY} may carry. */
    public static final List<String> KNOWN_GROUPS = List.of("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024");

    private PostQuantumByHost() {}
}
