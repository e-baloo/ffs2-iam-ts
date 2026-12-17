-- Explicit, closed fields for the approved Organization status-application audit family (docs/16 §7).
-- Declarative constraints only (no business triggers, see migration 018); the per-action shape is enforced by the
-- application audit-event catalog before any row is written.
ALTER TABLE audit_events
ADD COLUMN resulting_status TEXT
CHECK (resulting_status IS NULL OR resulting_status IN ('active', 'suspended', 'deleted'));

ALTER TABLE audit_events
ADD COLUMN source_revision INTEGER
CHECK (source_revision IS NULL OR source_revision >= 0);

-- A tenant event whose parent customer is not projected yet waits here, newest source revision only. It is not a
-- projection row, so nothing in it can authorize; it is applied, in the same transaction, when the customer arrives.
-- There is deliberately no foreign key to customer_refs: the parent is unknown by definition.
CREATE TABLE organization_quarantined_tenants (
    customer_id TEXT NOT NULL CHECK (length(customer_id) > 0),
    tenant_id TEXT NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 63),
    event_id TEXT NOT NULL CHECK (length(event_id) BETWEEN 1 AND 128),
    label TEXT NOT NULL CHECK (length(label) > 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'deleted')),
    source_revision INTEGER NOT NULL CHECK (source_revision >= 0),
    received_at_ms INTEGER NOT NULL CHECK (received_at_ms >= 0),
    PRIMARY KEY (customer_id, tenant_id)
) STRICT, WITHOUT ROWID;
