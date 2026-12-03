-- The CVE/EOL correlation schedulers now compare, every tick (35-40s), their freshly derived
-- TECH_* findings with every active target's open findings of their module, to resolve findings
-- whose fingerprint has gone (StaleSynthesizedFindings). Every existing findings index leads with
-- target_id, so "all open findings of one module" would scan the table each tick. Partial on
-- OPEN: the rows that query reads are a small, bounded fraction of the table.
CREATE INDEX idx_findings_open_module ON findings (module_type) WHERE status = 'OPEN';
