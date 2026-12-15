ALTER TABLE audit_events
ADD COLUMN machine_principal_id TEXT
CHECK (machine_principal_id IS NULL OR length(machine_principal_id) > 0);

CREATE TRIGGER audit_machine_principal_metadata_insert_guard
BEFORE INSERT ON audit_events
WHEN
    (
        NEW.action IN (
            'machine.binding.created',
            'machine.binding.creation_denied',
            'machine.binding.retired',
            'machine.binding.retirement_denied'
        )
        AND (NEW.machine_principal_id IS NULL OR length(NEW.machine_principal_id) = 0)
    )
    OR (
        NEW.action NOT IN (
            'machine.binding.created',
            'machine.binding.creation_denied',
            'machine.binding.retired',
            'machine.binding.retirement_denied'
        )
        AND NEW.machine_principal_id IS NOT NULL
    )
    OR (
        NEW.action IN ('machine.binding.created', 'machine.binding.retired')
        AND (
            NEW.subject_type IS NOT 'machine-binding'
            OR NEW.subject_id IS NULL
            OR NEW.customer_id IS NULL
            OR NEW.tenant_id IS NOT NULL
            OR NEW.platform_scope <> 0
        )
    )
    OR (
        NEW.action = 'machine.principal.created'
        AND (
            NEW.subject_type IS NOT 'machine-principal'
            OR NEW.subject_id IS NULL
            OR NEW.customer_id IS NULL
            OR NEW.tenant_id IS NOT NULL
            OR NEW.platform_scope <> 0
        )
    )
    OR (
        NEW.action = 'machine.principal.creation_denied'
        AND (
            NEW.subject_type IS NOT NULL
            OR NEW.subject_id IS NOT NULL
            OR NEW.customer_id IS NOT NULL
            OR NEW.tenant_id IS NOT NULL
            OR NEW.platform_scope <> 0
        )
    )
    OR (
        NEW.action IN ('machine.binding.creation_denied', 'machine.binding.retirement_denied')
        AND (
            NEW.subject_type IS NOT NULL
            OR NEW.subject_id IS NOT NULL
            OR NEW.customer_id IS NOT NULL
            OR NEW.tenant_id IS NOT NULL
            OR NEW.platform_scope <> 0
        )
    )
BEGIN
    SELECT RAISE(ABORT, 'machine audit metadata is invalid');
END;

CREATE TRIGGER machine_client_bindings_active_customer_required
BEFORE INSERT ON machine_client_bindings
WHEN NEW.retired_at_ms IS NULL AND NOT EXISTS (
    SELECT 1
    FROM service_principals
    INNER JOIN customer_refs ON customer_refs.customer_id = service_principals.customer_id
    WHERE service_principals.service_principal_id = NEW.service_principal_id
        AND service_principals.is_active = 1
        AND customer_refs.status = 'active'
)
BEGIN
    SELECT RAISE(ABORT, 'machine client binding is unavailable');
END;

CREATE TRIGGER machine_principals_are_retained
BEFORE DELETE ON service_principals
BEGIN
    SELECT RAISE(ABORT, 'machine principals are retained');
END;

CREATE TRIGGER machine_client_bindings_are_retained
BEFORE DELETE ON machine_client_bindings
BEGIN
    SELECT RAISE(ABORT, 'machine client bindings are retained');
END;
