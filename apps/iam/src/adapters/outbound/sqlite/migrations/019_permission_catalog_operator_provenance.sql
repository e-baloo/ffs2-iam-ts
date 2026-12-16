ALTER TABLE permission_catalogs
ADD COLUMN imported_by_operator_user_id TEXT
REFERENCES platform_operator_bindings (user_id) ON DELETE RESTRICT
CHECK (
    imported_by_operator_user_id IS NULL
    OR length(imported_by_operator_user_id) > 0
);

ALTER TABLE customer_permission_catalog_approvals
ADD COLUMN approved_by_operator_user_id TEXT
REFERENCES platform_operator_bindings (user_id) ON DELETE RESTRICT
CHECK (
    approved_by_operator_user_id IS NULL
    OR length(approved_by_operator_user_id) > 0
);
