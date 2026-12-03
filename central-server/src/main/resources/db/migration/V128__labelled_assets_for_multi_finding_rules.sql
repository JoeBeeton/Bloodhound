-- Findings are keyed on (target_id, rule_id, affected_asset), and FindingReconciler keeps only the
-- first of several reported findings that share a key. These rules emit one finding per
-- technology / breach / provider / listed IP but used one shared asset, so all but one per host
-- were silently dropped:
--   TECH_KNOWN_CVE, TECH_KNOWN_EXPLOITED_VULNERABILITY,
--   TECH_EOL_SOFTWARE_DETECTED, TECH_EOL_APPROACHING   host            -> host (technology)
--   BREACH_EMAIL_DOMAIN_IN_KNOWN_BREACH                 domain          -> domain (breachName)
--   EXPOSURE_CLOUD_BUCKET_BRUTEFORCE_DISCOVERED_PUBLIC  candidateName   -> candidateName (PROVIDER)
--   NETWORK_IP_KNOWN_BOTNET_C2                          host            -> host (ipAddress)
-- The emitters now produce the right-hand shape. Left alone, every existing row would be resolved
-- on its next run and re-inserted under the new asset, resetting first-detected dates, and the
-- history diff (FindingDiffEngine keys on rule + asset) would show each one as fixed-and-new.
-- So existing rows are rewritten in place, from the label the emitter already stored in evidence.
--
-- Safe against idx_findings_target_rule_asset_open (unique on target, rule, asset WHERE OPEN):
-- that index already allowed at most one OPEN row per old (target, rule, asset), and each row maps
-- to exactly one new asset by appending its own label, so two OPEN rows can only meet on a new key
-- if one of them already had it - excluded by the NOT EXISTS below, which is defensive (Flyway runs
-- before any scheduler could have written the new shape). Non-OPEN rows (RESOLVED, DISMISSED,
-- ACCEPTED_RISK) have no unique constraint and are rewritten too, so history and triage decisions
-- line up with the new keys.
--
-- Rows whose evidence lacks the label, and rows already in "asset (label)" form, are left
-- untouched; an OPEN one of those is resolved and re-created on its rule's next run, as before.
-- A host reporting one technology at two versions gets "host (tech version)" per version from now
-- on (see TechFindingAssets); its migrated "host (tech)" row resolves on the next synthesis then.
WITH relabelled AS (
    SELECT f.id,
           f.target_id,
           f.rule_id,
           f.status,
           f.affected_asset || ' (' || (CASE
               WHEN f.rule_id IN ('TECH_KNOWN_CVE', 'TECH_KNOWN_EXPLOITED_VULNERABILITY',
                                  'TECH_EOL_SOFTWARE_DETECTED', 'TECH_EOL_APPROACHING')
                   THEN f.evidence->>'technology'
               WHEN f.rule_id = 'BREACH_EMAIL_DOMAIN_IN_KNOWN_BREACH' THEN f.evidence->>'breachName'
               WHEN f.rule_id = 'EXPOSURE_CLOUD_BUCKET_BRUTEFORCE_DISCOVERED_PUBLIC' THEN f.evidence->>'provider'
               WHEN f.rule_id = 'NETWORK_IP_KNOWN_BOTNET_C2' THEN f.evidence->>'ipAddress'
           END) || ')' AS new_asset
    FROM findings f
    WHERE f.rule_id IN ('TECH_KNOWN_CVE', 'TECH_KNOWN_EXPLOITED_VULNERABILITY',
                        'TECH_EOL_SOFTWARE_DETECTED', 'TECH_EOL_APPROACHING',
                        'BREACH_EMAIL_DOMAIN_IN_KNOWN_BREACH',
                        'EXPOSURE_CLOUD_BUCKET_BRUTEFORCE_DISCOVERED_PUBLIC',
                        'NETWORK_IP_KNOWN_BOTNET_C2')
      AND f.affected_asset NOT LIKE '% (%)'
)
UPDATE findings f
SET affected_asset = r.new_asset
FROM relabelled r
WHERE f.id = r.id
  AND r.new_asset IS NOT NULL                     -- label missing from evidence: NULL concatenation
  AND r.new_asset NOT LIKE '% ()'                 -- label present but empty
  AND length(r.new_asset) <= 500                  -- FindingPayload's own affectedAsset bound
  AND (r.status <> 'OPEN' OR NOT EXISTS (
      SELECT 1 FROM findings o
      WHERE o.status = 'OPEN'
        AND o.target_id = r.target_id
        AND o.rule_id = r.rule_id
        AND o.affected_asset = r.new_asset));
