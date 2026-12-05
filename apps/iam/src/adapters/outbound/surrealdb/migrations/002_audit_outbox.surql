-- SurrealDB 4.x native equivalent of the SQLite audit/outbox schema.
-- SQLite event_id primary keys are represented by required, unique fields;
-- audit_event is the typed record reference corresponding to the SQLite FK.
-- coordination_id is included because it is part of the current SQLite schema
-- (added there by migration 004_audit_coordination_id.sql).

DEFINE TABLE audit_events SCHEMAFULL;

DEFINE FIELD event_id ON TABLE audit_events TYPE string
    ASSERT $value.len() > 0;
DEFINE FIELD schema_version ON TABLE audit_events TYPE int
    ASSERT $value > 0;
DEFINE FIELD occurred_at_ms ON TABLE audit_events TYPE int
    ASSERT $value >= 0;
DEFINE FIELD action ON TABLE audit_events TYPE string
    ASSERT $value.len() > 0;
DEFINE FIELD reason_code ON TABLE audit_events TYPE string
    ASSERT $value.len() > 0;
DEFINE FIELD origin ON TABLE audit_events TYPE string
    ASSERT $value.len() > 0;

DEFINE FIELD actor_kind ON TABLE audit_events TYPE option<string>
    ASSERT ($value IS NONE) = ($this.actor_id IS NONE);
DEFINE FIELD actor_id ON TABLE audit_events TYPE option<string>
    ASSERT ($value IS NONE) = ($this.actor_kind IS NONE);
DEFINE FIELD subject_type ON TABLE audit_events TYPE option<string>
    ASSERT ($value IS NONE) = ($this.subject_id IS NONE);
DEFINE FIELD subject_id ON TABLE audit_events TYPE option<string>
    ASSERT ($value IS NONE) = ($this.subject_type IS NONE);
DEFINE FIELD customer_id ON TABLE audit_events TYPE option<string>
    ASSERT $this.tenant_id IS NONE OR $value IS NOT NONE;
DEFINE FIELD tenant_id ON TABLE audit_events TYPE option<string>
    ASSERT $value IS NONE OR $this.customer_id IS NOT NONE;
DEFINE FIELD correlation_id ON TABLE audit_events TYPE option<string>;
DEFINE FIELD coordination_id ON TABLE audit_events TYPE option<string>;

DEFINE INDEX audit_events_event_id_unique ON TABLE audit_events FIELDS event_id UNIQUE;

DEFINE TABLE outbox_events SCHEMAFULL;

DEFINE FIELD event_id ON TABLE outbox_events TYPE string
    ASSERT $value.len() > 0;
DEFINE FIELD audit_event ON TABLE outbox_events TYPE record<audit_events>
    REFERENCE ON DELETE REJECT
    ASSERT record::exists($value) AND $value.event_id = $this.event_id;
DEFINE FIELD schema_version ON TABLE outbox_events TYPE int
    ASSERT $value > 0;
-- Keep the payload serialized as JSON text to preserve the SQLite adapter's
-- payload_json contract; this audit payload is required to have an object root.
DEFINE FIELD payload_json ON TABLE outbox_events TYPE string
    ASSERT type::is_object(encoding::json::decode($value));
DEFINE FIELD state ON TABLE outbox_events TYPE "pending" | "leased" | "published" | "quarantined"
    DEFAULT "pending"
    ASSERT (($value = "leased") = ($this.lease_owner IS NOT NONE AND $this.lease_expires_at_ms IS NOT NONE))
        AND (($value = "published") = ($this.published_at_ms IS NOT NONE));
DEFINE FIELD retry_count ON TABLE outbox_events TYPE int DEFAULT 0
    ASSERT $value >= 0;
DEFINE FIELD next_attempt_at_ms ON TABLE outbox_events TYPE int
    ASSERT $value >= 0;
DEFINE FIELD lease_owner ON TABLE outbox_events TYPE option<string>
    ASSERT ($this.state = "leased") = ($value IS NOT NONE AND $this.lease_expires_at_ms IS NOT NONE);
DEFINE FIELD lease_expires_at_ms ON TABLE outbox_events TYPE option<int>
    ASSERT ($this.state = "leased") = ($this.lease_owner IS NOT NONE AND $value IS NOT NONE);
DEFINE FIELD published_at_ms ON TABLE outbox_events TYPE option<int>
    ASSERT ($this.state = "published") = ($value IS NOT NONE);
DEFINE FIELD last_error ON TABLE outbox_events TYPE option<string>;
DEFINE FIELD created_at_ms ON TABLE outbox_events TYPE int
    ASSERT $value >= 0;

DEFINE INDEX outbox_events_event_id_unique ON TABLE outbox_events FIELDS event_id UNIQUE;
-- SurrealDB has no partial B-tree index equivalent to SQLite's WHERE clause;
-- this composite index covers the same columns across all states.
DEFINE INDEX outbox_events_ready_for_delivery
    ON TABLE outbox_events FIELDS state, next_attempt_at_ms, created_at_ms;
