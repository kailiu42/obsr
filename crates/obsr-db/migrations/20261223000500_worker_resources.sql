SET LOCAL lock_timeout = '2s';

ALTER TABLE workers
    ADD COLUMN capacity jsonb,
    ADD COLUMN execution_class text,
    ADD COLUMN capabilities text[] NOT NULL DEFAULT '{}';
