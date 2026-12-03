-- ZapAlertMapper used to emit one finding per plugin per crawled URL, so a header the server never
-- sends became up to a dozen ZAP_ALERT_* findings on one host. Site-wide header plugins (the list
-- in worker ZapAlertGrouping.SITE_WIDE - ZapAlertGroupingTest pins that this list matches it) now
-- produce one finding per plugin per host, affected_asset = the lower-cased hostname, the URLs in
-- evidence. Left alone, every existing per-URL row would resolve on the host's next deep scan and
-- one new row appear, resetting first-detected dates; so existing rows are rewritten in place.
--
-- Which rows: ZAP_ACTIVE_SCAN findings of those plugins whose asset is an http(s) URL and whose
-- URL host equals the row's scan_scope (the per-host job's host, see V53). The host is derived as
-- ZapAlertMapper#hostOf does (lower-cased URI host). Rows with no scan_scope (pre-V53 legacy), or a
-- URL this regex reads differently from java.net.URI (userinfo, IPv6 literals), are left alone and
-- resolve and re-create on the next scan as before.
--
-- Cookie plugins (10010/10011/10054, now keyed "host: cookieName") are NOT migrated: the cookie
-- name was only ever stored redacted (evidence.param is a hash), so the new key cannot be built.
-- Their open rows resolve on the next deep scan and re-appear under the new key. Alerts now dropped
-- as native-rule duplicates (NativeRuleDuplicates) simply resolve on the next deep scan.
--
-- Several OPEN rows (one per URL) collapse onto one (target, rule, host) key. Keep-one rule, fully
-- deterministic: the oldest row (created_at, then id) stays OPEN under the host asset; the others
-- are marked RESOLVED (resolved_at = now()) under the same host asset. If an OPEN row with the host
-- asset already exists (defensive - Flyway runs before any worker result is ingested), it is the
-- survivor and every migrated OPEN row is resolved.
--
-- DISMISSED / ACCEPTED_RISK / RESOLVED rows are rewritten to the host asset and keep their status,
-- so triage decisions and history group with the per-host finding. They are not chosen over an
-- OPEN row as "the" finding: FindingReconciler only ever matches OPEN rows (findOpenKeys), so
-- promoting a dismissed row would not stop the next scan inserting a fresh OPEN row - it would only
-- add churn. Analysts' decisions are preserved as rows either way.
--
-- Why this cannot violate idx_findings_target_rule_asset_open (unique (target_id, rule_id,
-- affected_asset) WHERE status = 'OPEN', V35): after the statement, the only OPEN row on a given
-- (target, rule, host) is either the pre-existing host-asset row or the single rank-1 survivor,
-- never both (has_open_host_row resolves the survivor). Every other migrated row leaves the index
-- in the same tuple update that gives it the host asset (status becomes RESOLVED, or was already
-- non-OPEN), so not even a transient duplicate exists while the UPDATE runs. The EXISTS check reads
-- the statement's start snapshot, so it cannot see the survivor's own new value. Rows outside this
-- statement keep their URL asset, a different key.
--
-- Unexecuted at authoring time: no Postgres was available in the environment this was written in.
WITH candidates AS (
    SELECT f.id,
           f.target_id,
           f.rule_id,
           f.status,
           f.created_at,
           lower(substring(f.affected_asset from '^[Hh][Tt][Tt][Pp][Ss]?://([^/:?#]+)')) AS host,
           lower(f.scan_scope) AS scope
    FROM findings f
    WHERE f.module_type = 'ZAP_ACTIVE_SCAN'
      AND f.rule_id IN ('ZAP_ALERT_10019', 'ZAP_ALERT_10020', 'ZAP_ALERT_10021', 'ZAP_ALERT_10035',
                        'ZAP_ALERT_10036', 'ZAP_ALERT_10037', 'ZAP_ALERT_10038', 'ZAP_ALERT_10039',
                        'ZAP_ALERT_10049', 'ZAP_ALERT_10052', 'ZAP_ALERT_10055', 'ZAP_ALERT_10056',
                        'ZAP_ALERT_10061', 'ZAP_ALERT_10063', 'ZAP_ALERT_10098', 'ZAP_ALERT_10106',
                        'ZAP_ALERT_90004', 'ZAP_ALERT_90033')
      AND f.scan_scope IS NOT NULL
      AND f.affected_asset ~* '^https?://'
),
ranked AS (
    SELECT c.id,
           c.status,
           c.host,
           ROW_NUMBER() OVER (
               PARTITION BY c.target_id, c.rule_id, c.host, (c.status = 'OPEN')
               ORDER BY c.created_at ASC, c.id ASC
           ) AS rank_in_status,
           EXISTS (
               SELECT 1 FROM findings o
               WHERE o.status = 'OPEN'
                 AND o.target_id = c.target_id
                 AND o.rule_id = c.rule_id
                 AND o.affected_asset = c.host
           ) AS has_open_host_row
    FROM candidates c
    WHERE c.host IS NOT NULL
      AND c.host <> ''
      AND c.host = c.scope
)
UPDATE findings f
SET affected_asset = r.host,
    status = CASE
        WHEN r.status = 'OPEN' AND (r.rank_in_status > 1 OR r.has_open_host_row) THEN 'RESOLVED'
        ELSE f.status
    END,
    resolved_at = CASE
        WHEN r.status = 'OPEN' AND (r.rank_in_status > 1 OR r.has_open_host_row) THEN now()
        ELSE f.resolved_at
    END,
    updated_at = now()
FROM ranked r
WHERE f.id = r.id;
