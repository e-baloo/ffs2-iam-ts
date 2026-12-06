CREATE TABLE platform_operator_bindings (
    user_id TEXT PRIMARY KEY NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    revoked_at_ms INTEGER,
    CHECK (
        (status = 'active' AND revoked_at_ms IS NULL) OR
        (status = 'revoked' AND revoked_at_ms IS NOT NULL AND revoked_at_ms >= created_at_ms)
    ),
    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE TABLE iam_bootstrap_state (
    singleton_id INTEGER PRIMARY KEY NOT NULL CHECK (singleton_id = 1),
    initial_operator_user_id TEXT NOT NULL,
    completed_at_ms INTEGER NOT NULL CHECK (completed_at_ms >= 0),
    FOREIGN KEY (initial_operator_user_id) REFERENCES platform_operator_bindings (user_id) ON DELETE RESTRICT
) STRICT;

CREATE TRIGGER iam_bootstrap_state_is_immutable_update
BEFORE UPDATE ON iam_bootstrap_state
BEGIN
    SELECT RAISE(ABORT, 'IAM bootstrap completion is immutable');
END;

CREATE TRIGGER iam_bootstrap_state_is_immutable_delete
BEFORE DELETE ON iam_bootstrap_state
BEGIN
    SELECT RAISE(ABORT, 'IAM bootstrap completion is immutable');
END;
