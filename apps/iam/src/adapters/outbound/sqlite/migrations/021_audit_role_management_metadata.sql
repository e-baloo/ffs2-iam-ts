-- Explicit, closed fields for the approved role-management audit family (docs/16 §2).
-- Declarative constraints only (no business triggers, see migration 018); the per-action shape is enforced by
-- the application audit-event catalog before any row is written.
ALTER TABLE audit_events
ADD COLUMN permission_id TEXT
CHECK (permission_id IS NULL OR length(permission_id) BETWEEN 1 AND 255);

ALTER TABLE audit_events
ADD COLUMN principal_kind TEXT
CHECK (principal_kind IS NULL OR principal_kind IN ('user', 'machine-principal'));

ALTER TABLE audit_events
ADD COLUMN principal_id TEXT
CHECK (principal_id IS NULL OR length(principal_id) > 0);

