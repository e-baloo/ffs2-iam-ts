CREATE TABLE users (
    user_id TEXT PRIMARY KEY NOT NULL CHECK (length(user_id) > 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'deleted')),
    security_epoch INTEGER NOT NULL DEFAULT 0 CHECK (security_epoch >= 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= created_at_ms)
) STRICT;

CREATE TABLE external_identities (
    issuer TEXT NOT NULL CHECK (length(issuer) > 0),
    subject TEXT NOT NULL CHECK (length(subject) > 0),
    user_id TEXT NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    PRIMARY KEY (issuer, subject),
    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE TABLE customer_refs (
    customer_id TEXT PRIMARY KEY NOT NULL CHECK (length(customer_id) > 0),
    label TEXT NOT NULL CHECK (length(label) > 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'deleted')),
    source_revision INTEGER NOT NULL CHECK (source_revision >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE TRIGGER customer_refs_tombstones_are_retained
BEFORE DELETE ON customer_refs
BEGIN
    SELECT RAISE(ABORT, 'customer projection rows must be retained as tombstones');
END;

CREATE TABLE tenant_refs (
    customer_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 63),
    label TEXT NOT NULL CHECK (length(label) > 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'deleted')),
    source_revision INTEGER NOT NULL CHECK (source_revision >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0),
    PRIMARY KEY (customer_id, tenant_id),
    FOREIGN KEY (customer_id) REFERENCES customer_refs (customer_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE TRIGGER tenant_refs_identity_immutable
BEFORE UPDATE OF customer_id, tenant_id ON tenant_refs
WHEN OLD.customer_id <> NEW.customer_id OR OLD.tenant_id <> NEW.tenant_id
BEGIN
    SELECT RAISE(ABORT, 'tenant identity and parent are immutable');
END;

CREATE TRIGGER tenant_refs_tombstones_are_retained
BEFORE DELETE ON tenant_refs
BEGIN
    SELECT RAISE(ABORT, 'tenant projection rows must be retained as tombstones');
END;

CREATE TABLE customer_memberships (
    user_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= created_at_ms),
    PRIMARY KEY (user_id, customer_id),
    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE RESTRICT,
    FOREIGN KEY (customer_id) REFERENCES customer_refs (customer_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE TABLE tenant_memberships (
    user_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    PRIMARY KEY (user_id, customer_id, tenant_id),
    FOREIGN KEY (user_id, customer_id)
        REFERENCES customer_memberships (user_id, customer_id) ON DELETE RESTRICT,
    FOREIGN KEY (customer_id, tenant_id)
        REFERENCES tenant_refs (customer_id, tenant_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE INDEX customer_memberships_by_customer_status
    ON customer_memberships (customer_id, status, user_id);

CREATE INDEX tenant_memberships_by_tenant
    ON tenant_memberships (customer_id, tenant_id, user_id);
