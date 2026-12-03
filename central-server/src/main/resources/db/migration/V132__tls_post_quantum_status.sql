-- Per-host post-quantum key-exchange status from TLS_ANALYSIS, for the post-quantum readiness
-- view. TLS_NO_POST_QUANTUM_KEY_EXCHANGE findings only record the hosts that failed, so a share of
-- ready hosts cannot be worked out from findings alone; this records every host the module could
-- assess (see PostQuantumByHost in bloodhound-common). A current-state snapshot like fingerprints
-- (V11): each scan overwrites the host's row. Tier 1 scans rotate through a capped batch of
-- subdomains, so rows have different ages; readers only count rows checked recently.
CREATE TABLE tls_post_quantum_status (
    target_id   UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    hostname    TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('SUPPORTED', 'NOT_SUPPORTED', 'NO_TLS13', 'UNKNOWN')),
    -- The selected hybrid group (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024); only
    -- ever set for SUPPORTED.
    group_name  TEXT,
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_id, hostname),
    CHECK (group_name IS NULL OR status = 'SUPPORTED')
);
