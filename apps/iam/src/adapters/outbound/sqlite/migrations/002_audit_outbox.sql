CREATE TABLE audit_events (
    event_id TEXT PRIMARY KEY NOT NULL CHECK (length(event_id) > 0),
    schema_version INTEGER NOT NULL CHECK (schema_version > 0),
    occurred_at_ms INTEGER NOT NULL CHECK (occurred_at_ms >= 0),
    action TEXT NOT NULL CHECK (length(action) > 0),
    reason_code TEXT NOT NULL CHECK (length(reason_code) > 0),
    origin TEXT NOT NULL CHECK (length(origin) > 0),
    actor_kind TEXT,
    actor_id TEXT,
    subject_type TEXT,
    subject_id TEXT,
    customer_id TEXT,
    tenant_id TEXT,
    correlation_id TEXT,
    CHECK ((actor_kind IS NULL) = (actor_id IS NULL)),
    CHECK ((subject_type IS NULL) = (subject_id IS NULL)),
    CHECK (tenant_id IS NULL OR customer_id IS NOT NULL)
) STRICT;

CREATE TABLE outbox_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    schema_version INTEGER NOT NULL CHECK (schema_version > 0),
    payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'leased', 'published', 'quarantined')),
    retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    next_attempt_at_ms INTEGER NOT NULL CHECK (next_attempt_at_ms >= 0),
    lease_owner TEXT,
    lease_expires_at_ms INTEGER,
    published_at_ms INTEGER,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    FOREIGN KEY (event_id) REFERENCES audit_events (event_id) ON DELETE RESTRICT,
    CHECK ((state = 'leased') = (lease_owner IS NOT NULL AND lease_expires_at_ms IS NOT NULL)),
    CHECK ((state = 'published') = (published_at_ms IS NOT NULL))
) STRICT;

CREATE INDEX outbox_events_ready_for_delivery
    ON outbox_events (state, next_attempt_at_ms, created_at_ms)
    WHERE state IN ('pending', 'leased');
