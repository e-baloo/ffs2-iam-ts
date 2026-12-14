CREATE TABLE customer_oidc_connection_approvals (
    customer_id TEXT NOT NULL,
    connection_id TEXT NOT NULL CHECK (length(connection_id) BETWEEN 1 AND 128),
    issuer TEXT NOT NULL CHECK (length(issuer) > 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= created_at_ms),
    PRIMARY KEY (customer_id, connection_id),
    FOREIGN KEY (customer_id) REFERENCES customer_refs (customer_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE INDEX customer_oidc_connection_approvals_by_connection
    ON customer_oidc_connection_approvals (connection_id, issuer, status, customer_id);

CREATE TABLE customer_human_authentication_policies (
    customer_id TEXT PRIMARY KEY NOT NULL,
    required_assurance_profile TEXT NOT NULL CHECK (required_assurance_profile IN ('webauthn_uv_v1')),
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= created_at_ms),
    FOREIGN KEY (customer_id) REFERENCES customer_refs (customer_id) ON DELETE RESTRICT
) STRICT;
