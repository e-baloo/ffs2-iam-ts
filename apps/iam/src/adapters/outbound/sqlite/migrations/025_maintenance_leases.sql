-- One row per periodic maintenance task. A worker may run the task only while it holds the row; the lease expires on
-- its own, so a crashed worker never blocks the task for longer than one interval. This is the shared state that
-- keeps several IAM processes on the same database from all running the same housekeeping.
CREATE TABLE maintenance_leases (
    task TEXT PRIMARY KEY NOT NULL CHECK (length(task) BETWEEN 1 AND 64 AND task = trim(task)),
    owner TEXT NOT NULL CHECK (length(owner) BETWEEN 1 AND 128),
    acquired_at_ms INTEGER NOT NULL CHECK (acquired_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > acquired_at_ms)
) STRICT, WITHOUT ROWID;
