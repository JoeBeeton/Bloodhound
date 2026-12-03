-- Two rules for missing hybrid post-quantum key exchange. TLS_NO_POST_QUANTUM_KEY_EXCHANGE comes
-- from TLS_ANALYSIS (Tier 1, PostQuantumKeyExchangeProbe) and only fires for hosts that support
-- TLS 1.3. NETWORK_SSH_NO_POST_QUANTUM_KEY_EXCHANGE comes from the deep port scan's SSH algorithm
-- enumeration (Tier 2 only), so it is excluded from the Tier-1-only score like
-- NETWORK_SSH_WEAK_ALGORITHM_SUPPORTED (V115). Weights follow the MEDIUM rules in each category
-- (TLS_NO_FORWARD_SECRECY 0.8; NETWORK_DNS_OPEN_RESOLVER/NETWORK_CLEARTEXT_MAIL_PROTOCOL_EXPOSED 0.5).
INSERT INTO rules_catalog (rule_id, category, default_severity, title, description, remediation_advice, weight, enabled, emitted_by_tier1) VALUES
('TLS_NO_POST_QUANTUM_KEY_EXCHANGE', 'TLS', 'MEDIUM',
 'No post-quantum key exchange',
 'This host supports TLS 1.3 but rejected every hybrid post-quantum key-exchange group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). Its sessions are protected by classical key exchange alone. An attacker who records the encrypted traffic today could decrypt it later, once a sufficiently large quantum computer exists ("harvest now, decrypt later") - a real risk for data that must stay confidential for years. The UK NCSC''s post-quantum migration timeline asks organisations to have a migration plan by 2028, migrate their highest-priority systems by 2031 and complete migration by 2035.',
 'Enable hybrid post-quantum key exchange (X25519MLKEM768) for TLS 1.3 on this host - for example OpenSSL 3.5 or newer offers it by default - or terminate TLS at a CDN or load balancer that supports it. Classical groups stay enabled alongside it for older clients.',
 0.8, TRUE, TRUE),
('NETWORK_SSH_NO_POST_QUANTUM_KEY_EXCHANGE', 'NETWORK', 'MEDIUM',
 'SSH server offers no post-quantum key exchange',
 'The deep scan''s SSH handshake probe found this server offers no post-quantum hybrid key-exchange algorithm (such as mlkem768x25519-sha256 or sntrup761x25519-sha512). Its sessions are protected by classical key exchange alone. An attacker who records the encrypted traffic today could decrypt it later, once a sufficiently large quantum computer exists ("harvest now, decrypt later"). The UK NCSC''s post-quantum migration timeline asks organisations to have a migration plan by 2028, migrate their highest-priority systems by 2031 and complete migration by 2035.',
 'Enable a hybrid post-quantum key exchange in the SSH daemon: mlkem768x25519-sha256 or sntrup761x25519-sha512. OpenSSH 9.0 and newer enable sntrup761x25519-sha512@openssh.com by default, and later releases add mlkem768x25519-sha256, so upgrading OpenSSH is usually enough. If KexAlgorithms is set explicitly in sshd_config, add one of these algorithms to it.',
 0.5, TRUE, FALSE);
