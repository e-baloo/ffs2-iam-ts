ALTER TABLE audit_events
ADD COLUMN previous_customer_id TEXT
CHECK (
    previous_customer_id IS NULL OR length(previous_customer_id) > 0
);

ALTER TABLE audit_events
ADD COLUMN target_customer_id TEXT
CHECK (
    target_customer_id IS NULL OR length(target_customer_id) > 0
);

CREATE TRIGGER audit_customer_switch_fields_are_closed
BEFORE INSERT ON audit_events
WHEN (
    (NEW.action = 'session.customer.switched'
        AND (NEW.previous_customer_id IS NULL OR NEW.target_customer_id IS NULL
            OR NEW.previous_customer_id = NEW.target_customer_id))
    OR (NEW.action <> 'session.customer.switched'
        AND (NEW.previous_customer_id IS NOT NULL OR NEW.target_customer_id IS NOT NULL))
)
BEGIN
    SELECT RAISE(ABORT, 'customer switch audit fields do not match the action');
END;
