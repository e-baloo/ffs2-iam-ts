CREATE TABLE operator_sessions (
    session_id TEXT PRIMARY KEY NOT NULL CHECK (length(session_id) > 0),
    user_id TEXT NOT NULL,
    user_security_epoch INTEGER NOT NULL CHECK (user_security_epoch >= 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    last_activity_at_ms INTEGER NOT NULL CHECK (last_activity_at_ms >= created_at_ms),
    idle_timeout_ms INTEGER NOT NULL CHECK (idle_timeout_ms > 0),
    idle_expires_at_ms INTEGER NOT NULL CHECK (idle_expires_at_ms > created_at_ms),
    absolute_expires_at_ms INTEGER NOT NULL CHECK (absolute_expires_at_ms > created_at_ms),
    authentication_connection_id TEXT NOT NULL CHECK (
        length(authentication_connection_id) BETWEEN 1 AND 128
        AND authentication_connection_id = trim(authentication_connection_id)
    ),
    proof_version INTEGER NOT NULL CHECK (proof_version = 1),
    proof_method TEXT NOT NULL CHECK (proof_method = 'webauthn'),
    proof_user_verified INTEGER NOT NULL CHECK (proof_user_verified = 1),
    authenticated_at_ms INTEGER NOT NULL CHECK (authenticated_at_ms > 0),
    timestamp_precision_ms INTEGER NOT NULL CHECK (timestamp_precision_ms > 0),
    revoked_at_ms INTEGER CHECK (revoked_at_ms IS NULL OR revoked_at_ms >= created_at_ms),
    version INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0),
    CHECK (last_activity_at_ms <= absolute_expires_at_ms),
    CHECK (idle_expires_at_ms <= absolute_expires_at_ms),
    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE RESTRICT
) STRICT;

CREATE INDEX operator_sessions_by_user_epoch ON operator_sessions (user_id, user_security_epoch);

CREATE TABLE operator_refresh_families (
    family_id TEXT PRIMARY KEY NOT NULL CHECK (length(family_id) > 0),
    session_id TEXT NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    absolute_expires_at_ms INTEGER NOT NULL CHECK (absolute_expires_at_ms > created_at_ms),
    revoked_at_ms INTEGER CHECK (revoked_at_ms IS NULL OR revoked_at_ms >= created_at_ms),
    version INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0),
    FOREIGN KEY (session_id) REFERENCES operator_sessions (session_id) ON DELETE RESTRICT
) STRICT;

CREATE TABLE operator_refresh_credentials (
    credential_digest TEXT PRIMARY KEY NOT NULL
        CHECK (length(credential_digest) = 64 AND credential_digest NOT GLOB '*[^0-9a-f]*'),
    family_id TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL CHECK (issued_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > issued_at_ms),
    consumed_at_ms INTEGER CHECK (consumed_at_ms IS NULL OR consumed_at_ms >= issued_at_ms),
    replaced_by_digest TEXT,
    CHECK (replaced_by_digest IS NULL OR consumed_at_ms IS NOT NULL),
    FOREIGN KEY (family_id) REFERENCES operator_refresh_families (family_id) ON DELETE RESTRICT
) STRICT;

CREATE UNIQUE INDEX operator_refresh_credentials_one_active_per_family
    ON operator_refresh_credentials (family_id)
    WHERE consumed_at_ms IS NULL;

CREATE INDEX operator_refresh_credentials_by_family
    ON operator_refresh_credentials (family_id, issued_at_ms);
