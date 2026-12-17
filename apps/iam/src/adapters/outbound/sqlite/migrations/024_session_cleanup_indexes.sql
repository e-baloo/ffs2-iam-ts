-- Let the local session cleanup find ended sessions (idle-expired or revoked) and finished selection contexts
-- without scanning the whole tables. Absolute expiry never precedes idle expiry, so idle expiry bounds both.
CREATE INDEX sessions_by_idle_expiry ON sessions (idle_expires_at_ms);

CREATE INDEX sessions_by_revocation ON sessions (revoked_at_ms) WHERE revoked_at_ms IS NOT NULL;

CREATE INDEX operator_sessions_by_idle_expiry ON operator_sessions (idle_expires_at_ms);

CREATE INDEX operator_sessions_by_revocation ON operator_sessions (revoked_at_ms) WHERE revoked_at_ms IS NOT NULL;

CREATE INDEX customer_selection_contexts_by_expiry ON customer_selection_contexts (expires_at_ms);
