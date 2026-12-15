CREATE TABLE service_principals (
    service_principal_id TEXT PRIMARY KEY NOT NULL CHECK (length(service_principal_id) > 0),
    customer_id TEXT NOT NULL CHECK (length(customer_id) > 0),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= created_at_ms),
    FOREIGN KEY (customer_id) REFERENCES customer_refs (customer_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE TRIGGER service_principals_identity_is_immutable
BEFORE UPDATE OF service_principal_id ON service_principals
WHEN NEW.service_principal_id <> OLD.service_principal_id
BEGIN
    SELECT RAISE(ABORT, 'machine principal identity is immutable');
END;

CREATE TRIGGER service_principals_customer_is_immutable
BEFORE UPDATE OF customer_id ON service_principals
WHEN NEW.customer_id <> OLD.customer_id
BEGIN
    SELECT RAISE(ABORT, 'machine principal customer is immutable');
END;

CREATE INDEX service_principals_by_customer_active
    ON service_principals (customer_id, is_active, service_principal_id);

CREATE TABLE machine_client_bindings (
    binding_id TEXT PRIMARY KEY NOT NULL CHECK (length(binding_id) > 0),
    service_principal_id TEXT NOT NULL CHECK (length(service_principal_id) > 0),
    issuer TEXT NOT NULL CHECK (length(issuer) > 0),
    client_identifier TEXT NOT NULL CHECK (length(client_identifier) > 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    retired_at_ms INTEGER CHECK (retired_at_ms IS NULL OR retired_at_ms >= created_at_ms),
    UNIQUE (issuer, client_identifier),
    FOREIGN KEY (service_principal_id)
        REFERENCES service_principals (service_principal_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE TRIGGER machine_client_bindings_active_limit
BEFORE INSERT ON machine_client_bindings
WHEN NEW.retired_at_ms IS NULL AND (
    NOT EXISTS (
        SELECT 1
        FROM service_principals
        WHERE service_principal_id = NEW.service_principal_id
            AND is_active = 1
    )
    OR (
        SELECT count(*)
        FROM machine_client_bindings
        WHERE service_principal_id = NEW.service_principal_id
            AND retired_at_ms IS NULL
    ) >= 2
)
BEGIN
    SELECT RAISE(ABORT, 'machine client binding is unavailable');
END;

CREATE TRIGGER machine_client_bindings_identity_is_immutable
BEFORE UPDATE OF binding_id, service_principal_id, issuer, client_identifier, created_at_ms
ON machine_client_bindings
WHEN NEW.binding_id <> OLD.binding_id
    OR NEW.service_principal_id <> OLD.service_principal_id
    OR NEW.issuer <> OLD.issuer
    OR NEW.client_identifier <> OLD.client_identifier
    OR NEW.created_at_ms <> OLD.created_at_ms
BEGIN
    SELECT RAISE(ABORT, 'machine client binding identity is immutable');
END;

CREATE TRIGGER machine_client_bindings_retirement_is_terminal
BEFORE UPDATE OF retired_at_ms ON machine_client_bindings
WHEN OLD.retired_at_ms IS NOT NULL AND NEW.retired_at_ms IS NOT OLD.retired_at_ms
BEGIN
    SELECT RAISE(ABORT, 'machine client binding retirement is terminal');
END;

CREATE INDEX machine_client_bindings_by_principal_active
    ON machine_client_bindings (service_principal_id, retired_at_ms, binding_id);
