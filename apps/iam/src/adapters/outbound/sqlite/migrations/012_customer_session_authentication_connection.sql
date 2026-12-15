ALTER TABLE sessions
ADD COLUMN authentication_connection_id TEXT
CHECK (
    authentication_connection_id IS NULL OR (
        length(authentication_connection_id) BETWEEN 1 AND 128
        AND authentication_connection_id = trim(authentication_connection_id)
    )
);
