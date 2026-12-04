-- TLS_CERT_CHAIN_INCOMPLETE, from TLS_ANALYSIS (Tier 1, one finding per host). The server's
-- certificate is valid and chains to a publicly trusted root, but the server sends only part of
-- the chain (usually just the leaf) and leaves out the intermediate certificate(s). The worker
-- fetches the missing intermediates from the certificate's Authority Information Access
-- "CA Issuers" URL, as Chrome does, and reports this rule instead of
-- TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN when the completed chain validates against the same
-- trust store. The two rules are never both raised by one scan of a host.
-- Weight 0.6, half of TLS_CERT_SELF_SIGNED_OR_UNTRUSTED_CHAIN's 1.2 (V5): browsers keep working,
-- but non-browser clients fail to connect.
INSERT INTO rules_catalog (rule_id, category, default_severity, title, description, remediation_advice, weight, enabled, emitted_by_tier1) VALUES
('TLS_CERT_CHAIN_INCOMPLETE', 'TLS', 'MEDIUM',
 'Incomplete certificate chain: server does not send the intermediate certificate',
 'The certificate for this host is valid and publicly trusted, but the server does not send the intermediate certificate(s) that link it to the trusted root. Browsers such as Chrome usually cope by fetching the missing certificate themselves, so the site looks fine in a browser, but API clients, command-line tools (curl, OpenSSL), many mobile apps and other software (Java, Python, Go and others) do not, and fail to connect with a certificate error.',
 'Configure the web server or load balancer to serve the full certificate chain: the site''s certificate followed by the intermediate certificate(s). The CA supplies these as a bundle (often called the chain, CA bundle or fullchain file) alongside the certificate. Check the result with a non-browser client, for example: openssl s_client -connect host:443 -servername host, which should show the intermediate certificate(s) after the site''s own.',
 0.6, TRUE, TRUE);
