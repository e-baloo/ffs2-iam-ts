-- Explicit, closed fields for the approved authentication-configuration audit family (docs/16 family 5).
-- `resulting_status` stays reserved for Organization statuses: its CHECK is closed and SQLite cannot alter it without
-- rebuilding audit_events, so the configuration state has its own column. Declarative constraints only; the per-action
-- shape is enforced by the application audit-event catalog before any row is written.
ALTER TABLE audit_events
ADD COLUMN configuration_kind TEXT
CHECK (configuration_kind IS NULL OR configuration_kind IN ('oidc-connection-approval', 'human-assurance-policy'));

ALTER TABLE audit_events
ADD COLUMN configuration_status TEXT
CHECK (configuration_status IS NULL OR configuration_status IN ('active', 'revoked'));
