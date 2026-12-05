-- A score snapshot is now also written when a user dismisses, accepts the risk of, or reopens a
-- finding (see TriageScoreRecalculator), so the target's score changes straight away instead of
-- at the next scan run. Such a snapshot belongs to no scan run, so scan_run_id becomes nullable:
-- NULL means "recomputed after a triage action". Rows written at the end of a scan run keep their
-- scan_run_id exactly as before.
--
-- DROP NOT NULL only changes the catalog (no table rewrite, no scan). The foreign key and its
-- ON DELETE CASCADE are unchanged; a NULL scan_run_id is simply not checked against scan_runs.
ALTER TABLE score_snapshots
    ALTER COLUMN scan_run_id DROP NOT NULL;
