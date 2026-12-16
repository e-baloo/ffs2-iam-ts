-- Scoped roles, exact role permissions and explicit role assignments.
-- Declarative constraints only (no business triggers, see migration 018); lifecycle rules live in the
-- repository and application layer. No rows are seeded and no role is predefined here.

CREATE TABLE roles (
    role_id TEXT PRIMARY KEY NOT NULL CHECK (length(role_id) > 0),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('platform', 'customer', 'tenant')),
    customer_id TEXT,
    tenant_id TEXT CHECK (tenant_id IS NULL OR length(tenant_id) BETWEEN 1 AND 63),
    -- Canonical concrete scope: 'platform', 'customer:<id>' or 'tenant:<customerId>:<tenantId>'.
    scope_key TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= created_at_ms),
    CHECK (
        (scope_kind = 'platform' AND customer_id IS NULL AND tenant_id IS NULL AND scope_key = 'platform')
        OR (
            scope_kind = 'customer' AND customer_id IS NOT NULL AND tenant_id IS NULL
            AND scope_key = 'customer:' || customer_id
        )
        OR (
            scope_kind = 'tenant' AND customer_id IS NOT NULL AND tenant_id IS NOT NULL
            AND scope_key = 'tenant:' || customer_id || ':' || tenant_id
        )
    ),
    UNIQUE (role_id, scope_key),
    UNIQUE (scope_key, name),
    FOREIGN KEY (customer_id) REFERENCES customer_refs (customer_id) ON DELETE RESTRICT,
    -- A NULL tenant_id (platform/customer roles) skips this key; tenant roles must reference a real tenant.
    FOREIGN KEY (customer_id, tenant_id) REFERENCES tenant_refs (customer_id, tenant_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

-- One effect per permission and role, so a role cannot both allow and deny the same exact PermissionId.
CREATE TABLE role_permissions (
    role_id TEXT NOT NULL,
    permission_id TEXT NOT NULL CHECK (length(permission_id) > 0),
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    PRIMARY KEY (role_id, permission_id),
    FOREIGN KEY (role_id) REFERENCES roles (role_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

-- Role-reference fencing for catalog imports looks up exact PermissionIds across all roles.
CREATE INDEX role_permissions_by_permission ON role_permissions (permission_id, role_id);

-- The composite key to roles forces the assignment scope to equal the role owner's concrete scope.
CREATE TABLE user_role_assignments (
    user_id TEXT NOT NULL,
    role_id TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    PRIMARY KEY (user_id, role_id),
    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE RESTRICT,
    FOREIGN KEY (role_id, scope_key) REFERENCES roles (role_id, scope_key) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE INDEX user_role_assignments_by_scope ON user_role_assignments (user_id, scope_key);
CREATE INDEX user_role_assignments_by_role ON user_role_assignments (role_id, user_id);

-- Parent key for the customer-bound principal assignment foreign key below.
CREATE UNIQUE INDEX service_principals_by_id_customer ON service_principals (service_principal_id, customer_id);

-- A service principal is customer-bound, so it can only hold customer- or tenant-scoped roles of that customer.
CREATE TABLE service_principal_role_assignments (
    service_principal_id TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    role_id TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    PRIMARY KEY (service_principal_id, role_id),
    CHECK (
        scope_key = 'customer:' || customer_id
        OR substr(scope_key, 1, length('tenant:' || customer_id || ':')) = 'tenant:' || customer_id || ':'
    ),
    FOREIGN KEY (service_principal_id, customer_id)
        REFERENCES service_principals (service_principal_id, customer_id) ON DELETE RESTRICT,
    FOREIGN KEY (role_id, scope_key) REFERENCES roles (role_id, scope_key) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE INDEX service_principal_role_assignments_by_scope
    ON service_principal_role_assignments (service_principal_id, scope_key);
CREATE INDEX service_principal_role_assignments_by_role
    ON service_principal_role_assignments (role_id, service_principal_id);
