CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY NOT NULL CHECK (length(session_id) > 0),
    user_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    user_security_epoch INTEGER NOT NULL CHECK (user_security_epoch >= 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    last_activity_at_ms INTEGER NOT NULL CHECK (last_activity_at_ms >= created_at_ms),
    idle_timeout_ms INTEGER NOT NULL CHECK (idle_timeout_ms > 0),
    idle_expires_at_ms INTEGER NOT NULL CHECK (idle_expires_at_ms > created_at_ms),
    absolute_expires_at_ms INTEGER NOT NULL CHECK (absolute_expires_at_ms > created_at_ms),
    revoked_at_ms INTEGER CHECK (revoked_at_ms IS NULL OR revoked_at_ms >= created_at_ms),
    version INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0),
    CHECK (last_activity_at_ms <= absolute_expires_at_ms),
    CHECK (idle_expires_at_ms <= absolute_expires_at_ms),
    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE RESTRICT,
    FOREIGN KEY (customer_id) REFERENCES customer_refs (customer_id) ON DELETE RESTRICT
) STRICT;

CREATE INDEX sessions_by_user_epoch ON sessions (user_id, user_security_epoch);
CREATE INDEX sessions_by_customer_user ON sessions (customer_id, user_id);
