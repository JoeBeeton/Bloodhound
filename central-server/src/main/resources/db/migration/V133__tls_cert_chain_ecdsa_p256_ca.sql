-- TLS_CERT_CHAIN_ECDSA_P256_CA, from TLS_ANALYSIS (Tier 1, one finding per host). Following the
-- Chrome Security Team's announcement of 3 December 2026, Chrome stops trusting certification
-- authority keys on ECDSA P-256 (secp256r1) from 15 March 2027 and shows a full-page interstitial
-- for a site whose certificate chains to one. The worker reports HIGH before that date and CRITICAL
-- from it; the catalogue default is HIGH. Only CA certificates count (served intermediates and roots,
-- plus the root the chain resolves to in the trust store) - a P-256 leaf key is not distrusted.
-- Weight 1.0 is copied from TLS_CERT_EXPIRING_SOON (V5): both describe a certificate that is
-- about to lose browser trust, and the severity already rises to CRITICAL once it has.
INSERT INTO rules_catalog (rule_id, category, default_severity, title, description, remediation_advice, weight, enabled, emitted_by_tier1) VALUES
('TLS_CERT_CHAIN_ECDSA_P256_CA', 'TLS', 'HIGH',
 'Certificate chain uses an ECDSA P-256 CA key that Chrome stops trusting on 15 March 2027',
 'This host''s certificate chains through a certificate authority (an intermediate or root) whose own key is ECDSA P-256. Following the Chrome Security Team''s announcement of 3 December 2026, the chain will stop being trusted by Chrome on 15 March 2027: from then on, Chrome users see a full-page security warning instead of the site until it serves a certificate from a CA without a P-256 key. After that date the finding is raised to critical, because the chain is no longer trusted by Chrome. The site''s own (leaf) key being P-256 is not affected; only the CA keys in the chain are.',
 'Get a replacement certificate, before 15 March 2027, from a CA whose chain contains no ECDSA P-256 CA key - an RSA chain, or an ECDSA chain on P-384. Usually this means asking the CA, CDN or hosting provider that issues the certificate, since they choose the chain it is issued under. Where the certificate is issued automatically by a platform, confirm with the platform that renewals will use a compliant chain.',
 1.0, TRUE, TRUE);
