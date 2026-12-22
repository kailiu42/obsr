SET LOCAL lock_timeout = '5s';

CREATE SEQUENCE worker_component_registration_seq AS bigint NO CYCLE;

ALTER TABLE workers ADD COLUMN component_registration bigint;

-- Legacy dispatchers update registered_at when capabilities change but do not
-- know about the component fence. Only a component-aware registration can bind
-- a new generation, after the upsert and in the same transaction.
CREATE FUNCTION clear_worker_component_registration() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.component_registration := NULL;
    RETURN NEW;
END
$$;

CREATE TRIGGER workers_clear_component_registration BEFORE UPDATE OF registered_at ON workers
    FOR EACH ROW WHEN (OLD.component_registration IS NOT NULL)
    EXECUTE FUNCTION clear_worker_component_registration();
