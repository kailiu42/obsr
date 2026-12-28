SET LOCAL lock_timeout = '5s';

ALTER TABLE workers
    ADD COLUMN incarnation text,
    ADD COLUMN badhost_generation bigint NOT NULL DEFAULT 0;

ALTER TABLE build_jobs
    ADD COLUMN badhost_generations jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN claimed_badhost_generation bigint NOT NULL DEFAULT 0;

-- A legacy deadline was written as accepted_at + 24 hours. Recover the
-- 15-minute deadline at read time without rewriting the existing JSON maps.
CREATE FUNCTION badhost_deadline(deadlines jsonb, generations jsonb, worker text, generation bigint)
RETURNS timestamptz
LANGUAGE sql STABLE PARALLEL SAFE
AS $$
    SELECT CASE
        WHEN coalesce((generations ->> worker)::bigint, 0) <> generation THEN NULL
        WHEN generations ? worker THEN (deadlines ->> worker)::timestamptz
        ELSE (deadlines ->> worker)::timestamptz - interval '23 hours 45 minutes'
    END
$$;
