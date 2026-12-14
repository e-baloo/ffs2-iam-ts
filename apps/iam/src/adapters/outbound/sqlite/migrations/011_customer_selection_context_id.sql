ALTER TABLE customer_selection_contexts
    ADD COLUMN context_id TEXT CHECK (
        context_id IS NULL OR (
            length(context_id) = 36
            AND lower(context_id) GLOB '????????-????-7???-[89ab]???-????????????'
            AND context_id NOT GLOB '*[^0-9a-fA-F-]*'
        )
    );

CREATE UNIQUE INDEX customer_selection_contexts_by_context_id
    ON customer_selection_contexts (context_id COLLATE NOCASE)
    WHERE context_id IS NOT NULL;

CREATE TRIGGER customer_selection_context_requires_context_id
BEFORE INSERT ON customer_selection_contexts
WHEN NEW.context_id IS NULL
BEGIN
    SELECT RAISE(ABORT, 'selection context ID is required');
END;

CREATE TRIGGER customer_selection_context_id_is_immutable
BEFORE UPDATE OF context_id ON customer_selection_contexts
BEGIN
    SELECT RAISE(ABORT, 'selection context ID is immutable');
END;
