ALTER TABLE audit_events
ADD COLUMN catalog_version INTEGER
CHECK (catalog_version IS NULL OR catalog_version BETWEEN 1 AND 9007199254740991);

ALTER TABLE audit_events
ADD COLUMN catalog_manifest_sha256 TEXT
CHECK (
    catalog_manifest_sha256 IS NULL
    OR (
        length(catalog_manifest_sha256) = 64
        AND catalog_manifest_sha256 NOT GLOB '*[^0-9a-f]*'
    )
);

CREATE TRIGGER audit_permission_catalog_metadata_insert_guard
BEFORE INSERT ON audit_events
WHEN
    ((NEW.catalog_version IS NULL) <> (NEW.catalog_manifest_sha256 IS NULL))
    OR (
        NEW.action IN ('authorization.catalog.imported', 'authorization.catalog.approved')
        AND (
            NEW.catalog_version IS NULL
            OR NEW.catalog_manifest_sha256 IS NULL
            OR NEW.subject_type IS NOT 'permission-catalog'
            OR NEW.subject_id IS NULL
            OR NEW.actor_kind IS NOT 'platform-operator'
        )
    )
    OR (
        NEW.action = 'authorization.catalog.imported'
        AND (
            NEW.platform_scope <> 1
            OR NEW.customer_id IS NOT NULL
            OR NEW.tenant_id IS NOT NULL
        )
    )
    OR (
        NEW.action = 'authorization.catalog.approved'
        AND (
            NEW.platform_scope <> 0
            OR NEW.customer_id IS NULL
            OR NEW.tenant_id IS NOT NULL
        )
    )
    OR (
        NEW.action = 'authorization.catalog.import_denied'
        AND (
            NEW.actor_kind IS NOT NULL
            AND NEW.actor_kind NOT IN ('user', 'platform-operator')
            OR (
                NEW.subject_type IS NULL
                AND (
                    NEW.subject_id IS NOT NULL
                    OR NEW.platform_scope <> 0
                    OR NEW.customer_id IS NOT NULL
                )
            )
            OR (
                NEW.subject_type IS NOT NULL
                AND (
                    NEW.subject_type IS NOT 'permission-catalog'
                    OR NEW.subject_id IS NULL
                    OR NEW.platform_scope <> 1
                    OR NEW.customer_id IS NOT NULL
                )
            )
            OR NEW.tenant_id IS NOT NULL
        )
    )
    OR (
        NEW.action = 'authorization.catalog.approval_denied'
        AND (
            NEW.actor_kind IS NOT NULL
            AND NEW.actor_kind NOT IN ('user', 'platform-operator')
            OR NEW.platform_scope <> 0
            OR NEW.tenant_id IS NOT NULL
            OR ((NEW.subject_type IS NULL) <> (NEW.subject_id IS NULL))
            OR (
                NEW.subject_type IS NOT NULL
                AND NEW.subject_type IS NOT 'permission-catalog'
            )
        )
    )
    OR (
        NEW.action NOT IN (
            'authorization.catalog.imported',
            'authorization.catalog.import_denied',
            'authorization.catalog.approved',
            'authorization.catalog.approval_denied'
        )
        AND (NEW.catalog_version IS NOT NULL OR NEW.catalog_manifest_sha256 IS NOT NULL)
    )
BEGIN
    SELECT RAISE(ABORT, 'permission catalog audit metadata is invalid');
END;
