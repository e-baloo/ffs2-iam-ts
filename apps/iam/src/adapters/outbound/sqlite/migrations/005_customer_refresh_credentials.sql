CREATE TABLE refresh_families (
    family_id TEXT PRIMARY KEY NOT NULL CHECK (length(family_id) > 0),
    session_id TEXT NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    absolute_expires_at_ms INTEGER NOT NULL CHECK (absolute_expires_at_ms > created_at_ms),
    revoked_at_ms INTEGER CHECK (revoked_at_ms IS NULL OR revoked_at_ms >= created_at_ms),
    version INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0),
    FOREIGN KEY (session_id) REFERENCES sessions (session_id) ON DELETE RESTRICT
) STRICT;

CREATE TABLE refresh_credentials (
    credential_digest TEXT PRIMARY KEY NOT NULL
        CHECK (length(credential_digest) = 64 AND credential_digest NOT GLOB '*[^0-9a-f]*'),
    family_id TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL CHECK (issued_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > issued_at_ms),
    consumed_at_ms INTEGER CHECK (consumed_at_ms IS NULL OR consumed_at_ms >= issued_at_ms),
    replaced_by_digest TEXT,
    CHECK (replaced_by_digest IS NULL OR consumed_at_ms IS NOT NULL),
    FOREIGN KEY (family_id) REFERENCES refresh_families (family_id) ON DELETE RESTRICT
) STRICT;

CREATE UNIQUE INDEX refresh_credentials_one_active_per_family
    ON refresh_credentials (family_id)
    WHERE consumed_at_ms IS NULL;

CREATE INDEX refresh_credentials_by_family
    ON refresh_credentials (family_id, issued_at_ms);
