-- Organization snapshot synchronization state (docs/04, ADR-097). Declarative constraints only (no business
-- triggers, see migration 018). The checkpoint says up to which source revision a complete snapshot was applied; it
-- advances only after every page of the snapshot was applied. A run row is the operational trace of one attempt
-- (also a refused or failed one) and carries counts only; it never holds a label or a source payload.
CREATE TABLE organization_sync_checkpoints (
    source_id TEXT PRIMARY KEY NOT NULL CHECK (length(source_id) BETWEEN 1 AND 64),
    watermark INTEGER NOT NULL CHECK (watermark >= 0),
    completed_at_ms INTEGER NOT NULL CHECK (completed_at_ms >= 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE organization_sync_runs (
    run_id TEXT PRIMARY KEY NOT NULL CHECK (length(run_id) BETWEEN 1 AND 128),
    source_id TEXT NOT NULL CHECK (length(source_id) BETWEEN 1 AND 64),
    watermark INTEGER CHECK (watermark IS NULL OR watermark >= 0),
    outcome TEXT NOT NULL CHECK (outcome IN ('completed', 'already-applied', 'stale-snapshot', 'source-unavailable', 'failed')),
    customers INTEGER NOT NULL CHECK (customers >= 0),
    tenants INTEGER NOT NULL CHECK (tenants >= 0),
    absent_customers INTEGER NOT NULL CHECK (absent_customers >= 0),
    absent_tenants INTEGER NOT NULL CHECK (absent_tenants >= 0),
    started_at_ms INTEGER NOT NULL CHECK (started_at_ms >= 0),
    finished_at_ms INTEGER NOT NULL CHECK (finished_at_ms >= started_at_ms)
) STRICT, WITHOUT ROWID;

CREATE INDEX organization_sync_runs_by_source
    ON organization_sync_runs (source_id, finished_at_ms, run_id);
