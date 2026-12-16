CREATE TABLE permission_catalogs (
    catalog_namespace TEXT PRIMARY KEY NOT NULL CHECK (length(catalog_namespace) > 0),
    resource_identifier TEXT NOT NULL UNIQUE
        CHECK (length(resource_identifier) BETWEEN 1 AND 256),
    catalog_version INTEGER NOT NULL CHECK (catalog_version >= 1),
    manifest_sha256 TEXT NOT NULL CHECK (
        length(manifest_sha256) = 64
        AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    imported_at_ms INTEGER NOT NULL CHECK (imported_at_ms >= 0)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER permission_catalog_identity_is_immutable
BEFORE UPDATE OF catalog_namespace, resource_identifier ON permission_catalogs
WHEN NEW.catalog_namespace <> OLD.catalog_namespace
    OR NEW.resource_identifier <> OLD.resource_identifier
BEGIN
    SELECT RAISE(ABORT, 'permission catalog identity is immutable');
END;

CREATE TRIGGER permission_catalog_version_is_monotonic
BEFORE UPDATE OF catalog_version, manifest_sha256 ON permission_catalogs
WHEN NEW.catalog_version < OLD.catalog_version
    OR (NEW.catalog_version = OLD.catalog_version AND NEW.manifest_sha256 <> OLD.manifest_sha256)
BEGIN
    SELECT RAISE(ABORT, 'permission catalog revision is stale or conflicting');
END;

CREATE TABLE permission_catalog_entries (
    catalog_namespace TEXT NOT NULL,
    permission_id TEXT NOT NULL CHECK (length(permission_id) > 0),
    PRIMARY KEY (catalog_namespace, permission_id),
    FOREIGN KEY (catalog_namespace)
        REFERENCES permission_catalogs (catalog_namespace) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE TRIGGER permission_catalog_entries_namespace_match
BEFORE INSERT ON permission_catalog_entries
WHEN substr(NEW.permission_id, 1, length(NEW.catalog_namespace)) <> NEW.catalog_namespace
    OR substr(NEW.permission_id, length(NEW.catalog_namespace) + 1, 1) NOT IN (':', '.')
BEGIN
    SELECT RAISE(ABORT, 'permission identifier does not belong to catalog namespace');
END;

CREATE TRIGGER permission_catalog_entries_identity_is_immutable
BEFORE UPDATE OF catalog_namespace, permission_id ON permission_catalog_entries
WHEN NEW.catalog_namespace <> OLD.catalog_namespace OR NEW.permission_id <> OLD.permission_id
BEGIN
    SELECT RAISE(ABORT, 'permission catalog entry identity is immutable');
END;

CREATE TABLE customer_permission_catalog_approvals (
    customer_id TEXT NOT NULL,
    catalog_namespace TEXT NOT NULL,
    approved_at_ms INTEGER NOT NULL CHECK (approved_at_ms >= 0),
    PRIMARY KEY (customer_id, catalog_namespace),
    FOREIGN KEY (customer_id) REFERENCES customer_refs (customer_id) ON DELETE RESTRICT,
    FOREIGN KEY (catalog_namespace) REFERENCES permission_catalogs (catalog_namespace) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE TABLE customer_permission_scope_approvals (
    customer_id TEXT NOT NULL,
    catalog_namespace TEXT NOT NULL,
    permission_id TEXT NOT NULL,
    approved_at_ms INTEGER NOT NULL CHECK (approved_at_ms >= 0),
    PRIMARY KEY (customer_id, catalog_namespace, permission_id),
    FOREIGN KEY (customer_id, catalog_namespace)
        REFERENCES customer_permission_catalog_approvals (customer_id, catalog_namespace) ON DELETE RESTRICT,
    FOREIGN KEY (catalog_namespace, permission_id)
        REFERENCES permission_catalog_entries (catalog_namespace, permission_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE TRIGGER customer_permission_catalog_approval_identity_is_immutable
BEFORE UPDATE OF customer_id, catalog_namespace
ON customer_permission_catalog_approvals
WHEN NEW.customer_id <> OLD.customer_id OR NEW.catalog_namespace <> OLD.catalog_namespace
BEGIN
    SELECT RAISE(ABORT, 'customer catalog approval identity is immutable');
END;

CREATE TRIGGER customer_permission_scope_approval_identity_is_immutable
BEFORE UPDATE OF customer_id, catalog_namespace, permission_id
ON customer_permission_scope_approvals
WHEN NEW.customer_id <> OLD.customer_id
    OR NEW.catalog_namespace <> OLD.catalog_namespace
    OR NEW.permission_id <> OLD.permission_id
BEGIN
    SELECT RAISE(ABORT, 'customer scope approval identity is immutable');
END;

CREATE INDEX customer_permission_catalog_approvals_by_catalog
    ON customer_permission_catalog_approvals (catalog_namespace, customer_id);
