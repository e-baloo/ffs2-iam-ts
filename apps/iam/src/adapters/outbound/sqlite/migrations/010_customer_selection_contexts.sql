CREATE TABLE customer_selection_contexts (
    ticket_digest TEXT PRIMARY KEY NOT NULL CHECK (
        length(ticket_digest) = 64 AND ticket_digest NOT GLOB '*[^0-9a-f]*'
    ),
    browser_binding_digest TEXT NOT NULL CHECK (
        length(browser_binding_digest) = 64 AND browser_binding_digest NOT GLOB '*[^0-9a-f]*'
    ),
    user_id TEXT NOT NULL,
    issuer TEXT NOT NULL CHECK (length(issuer) > 0),
    subject TEXT NOT NULL CHECK (length(subject) > 0),
    connection_id TEXT NOT NULL CHECK (length(connection_id) BETWEEN 1 AND 128),
    user_security_epoch INTEGER NOT NULL CHECK (user_security_epoch >= 0),
    proof_version INTEGER NOT NULL CHECK (proof_version = 1),
    proof_method TEXT NOT NULL CHECK (proof_method = 'webauthn'),
    proof_user_verified INTEGER NOT NULL CHECK (proof_user_verified = 1),
    authenticated_at_ms INTEGER NOT NULL CHECK (authenticated_at_ms > 0),
    timestamp_precision_ms INTEGER NOT NULL CHECK (timestamp_precision_ms >= 1),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL CHECK (
        expires_at_ms - created_at_ms BETWEEN 1000 AND 300000
    ),
    status TEXT NOT NULL CHECK (status IN ('pending', 'confirmed', 'cancelled')),
    consumed_at_ms INTEGER,
    CHECK (ticket_digest <> browser_binding_digest),
    CHECK (
        (status = 'pending' AND consumed_at_ms IS NULL) OR
        (
            status IN ('confirmed', 'cancelled') AND consumed_at_ms IS NOT NULL
            AND consumed_at_ms >= created_at_ms AND consumed_at_ms < expires_at_ms
        )
    ),
    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE RESTRICT,
    FOREIGN KEY (issuer, subject) REFERENCES external_identities (issuer, subject) ON DELETE RESTRICT
) STRICT;

CREATE INDEX customer_selection_contexts_by_user_expiry
    ON customer_selection_contexts (user_id, status, expires_at_ms);

CREATE TRIGGER customer_selection_context_identity_matches_user
BEFORE INSERT ON customer_selection_contexts
WHEN NOT EXISTS (
    SELECT 1 FROM external_identities
    WHERE issuer = NEW.issuer AND subject = NEW.subject AND user_id = NEW.user_id
)
BEGIN
    SELECT RAISE(ABORT, 'selection context identity does not match User');
END;

CREATE TRIGGER customer_selection_context_security_fields_are_immutable
BEFORE UPDATE OF
    ticket_digest,
    browser_binding_digest,
    user_id,
    issuer,
    subject,
    connection_id,
    user_security_epoch,
    proof_version,
    proof_method,
    proof_user_verified,
    authenticated_at_ms,
    timestamp_precision_ms,
    created_at_ms,
    expires_at_ms
ON customer_selection_contexts
BEGIN
    SELECT RAISE(ABORT, 'selection context security fields are immutable');
END;

CREATE TRIGGER customer_selection_context_terminal_state_is_immutable
BEFORE UPDATE ON customer_selection_contexts
WHEN OLD.status <> 'pending'
BEGIN
    SELECT RAISE(ABORT, 'terminal selection context cannot be changed');
END;

CREATE TRIGGER customer_selection_context_status_transition_is_one_way
BEFORE UPDATE OF status, consumed_at_ms ON customer_selection_contexts
WHEN NOT (
    OLD.status = 'pending'
    AND NEW.status IN ('confirmed', 'cancelled')
    AND NEW.consumed_at_ms IS NOT NULL
)
BEGIN
    SELECT RAISE(ABORT, 'selection context status transition is invalid');
END;
