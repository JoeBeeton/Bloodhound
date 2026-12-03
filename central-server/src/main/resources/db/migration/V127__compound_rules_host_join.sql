-- CompoundRiskEngine now joins a target's findings per host (AssetHostKey) instead of per
-- literal affected_asset string: modules report one host as "host", "host:port",
-- "host: TLSv1", "_dmarc.host" or a full URL, so credential leaks on "host" could never
-- meet an unauthenticated service on "host:6379" and COMPOUND_CREDENTIAL_TO_DATA_PIVOT
-- never fired. With joining fixed, three patterns' trigger sets were tightened so they
-- don't fire trivially, and their catalog text is brought in line with the engine's own
-- (the engine text is what each finding carries; this is what the rules catalog shows):
--
--   CREDENTIAL_TO_DATA_PIVOT: the data-service side is now protocol-confirmed
--     unauthenticated services only (PORT_UNEXPECTED_OPEN_ADMIN_SERVICE, a bare open port,
--     is gone); the credentials side includes the newer credential/source leak rules.
--   CONTAINER_ESCAPE_AMPLIFICATION: the "other" finding must be unrelated to the Docker API
--     itself (not the TLS variant of the same probe, not anything on 2375/2376).
--   INTERCEPTABLE_ADMIN_ACCESS: TLS_NO_HSTS no longer counts as interceptable transport
--     (nearly every host lacks it); expired/mismatched certs, POODLE and a missing HTTP->HTTPS
--     redirect now do. Adminer and the H2 console join the admin-console set.
UPDATE rules_catalog SET
    description = 'This host leaks credentials or source (for example an exposed .env or config file, cloud or SSH keys, a heap dump, or a full .git checkout) AND separately exposes a database or admin service that was confirmed to answer without authentication on the same host. Neither finding alone hands over everything - together they''re close to a complete credential-to-data pivot: an attacker doesn''t need to guess or crack anything, just read the leaked secret and connect to the open service right next to it.'
WHERE rule_id = 'COMPOUND_CREDENTIAL_TO_DATA_PIVOT';

UPDATE rules_catalog SET
    description = 'An unauthenticated Docker Engine API is already close to full host compromise on its own (it can create, run, and mount volumes into containers). A second, unrelated Critical or High finding on the same host means whatever that finding exposes - credentials, another service, a misconfiguration - can very plausibly be reached or escalated from inside a container the Docker API lets an attacker spin up.'
WHERE rule_id = 'COMPOUND_CONTAINER_ESCAPE_AMPLIFICATION';

UPDATE rules_catalog SET
    description = 'An exposed admin console (for example a Jenkins script console, phpMyAdmin, Adminer, or an unauthenticated Kibana) is bad enough on its own. On this host it''s also reachable over a connection that isn''t safely encrypted - an untrusted, expired, or mismatched certificate, a legacy TLS/SSL protocol still accepted, or plain HTTP that is never redirected to HTTPS - meaning credentials typed into that console are at real risk of interception in transit, not just abuse once reached.',
    remediation_advice = 'Restrict access to the admin console (network-level allowlisting or authentication in front of it) and fix the transport on this host - a valid, trusted, unexpired certificate that matches the hostname, modern protocol versions only, and plain HTTP redirected to HTTPS.'
WHERE rule_id = 'COMPOUND_INTERCEPTABLE_ADMIN_ACCESS';
