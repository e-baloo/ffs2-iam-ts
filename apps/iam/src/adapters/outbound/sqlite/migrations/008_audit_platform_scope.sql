ALTER TABLE audit_events
    ADD COLUMN platform_scope INTEGER NOT NULL DEFAULT 0 CHECK (platform_scope IN (0, 1));

CREATE TRIGGER audit_events_platform_scope_insert_guard
BEFORE INSERT ON audit_events
WHEN NEW.platform_scope = 1 AND (NEW.customer_id IS NOT NULL OR NEW.tenant_id IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'Platform audit scope cannot include customer or tenant scope');
END;

CREATE TRIGGER audit_events_platform_scope_update_guard
BEFORE UPDATE OF platform_scope, customer_id, tenant_id ON audit_events
WHEN NEW.platform_scope = 1 AND (NEW.customer_id IS NOT NULL OR NEW.tenant_id IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'Platform audit scope cannot include customer or tenant scope');
END;
