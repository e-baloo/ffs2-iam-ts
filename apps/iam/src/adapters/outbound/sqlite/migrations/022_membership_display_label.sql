-- Optional per-customer display label of a member. It belongs to the membership, not to the User: each customer
-- names its own members, and no customer sees a label chosen by another. Format (NFC, no control characters) is
-- enforced by the domain parser; the table only bounds length and rejects the empty string.
ALTER TABLE customer_memberships
ADD COLUMN display_label TEXT
CHECK (display_label IS NULL OR length(display_label) BETWEEN 1 AND 100);
