CREATE TABLE session_authentication_evidence (
    session_id TEXT PRIMARY KEY NOT NULL,
    proof_version INTEGER NOT NULL CHECK (proof_version = 1),
    proof_method TEXT NOT NULL CHECK (proof_method = 'webauthn'),
    proof_user_verified INTEGER NOT NULL CHECK (proof_user_verified = 1),
    authenticated_at_ms INTEGER NOT NULL CHECK (authenticated_at_ms > 0),
    timestamp_precision_ms INTEGER NOT NULL CHECK (timestamp_precision_ms > 0),
    FOREIGN KEY (session_id) REFERENCES sessions (session_id) ON DELETE RESTRICT
) STRICT;
