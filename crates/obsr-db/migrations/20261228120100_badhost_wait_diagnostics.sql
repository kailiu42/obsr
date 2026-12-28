SET LOCAL lock_timeout = '5s';

ALTER TABLE build_jobs
    ADD COLUMN badhost_wait_workers jsonb,
    ADD COLUMN badhost_wait_checked_at timestamptz;

-- Only registered workers with a current, unexpired exclusion can support the diagnosis.
CREATE FUNCTION active_badhost_generations(deadlines jsonb, generations jsonb)
RETURNS jsonb
LANGUAGE sql STABLE
AS $$
    SELECT jsonb_object_agg(w.worker_id, w.badhost_generation)
    FROM jsonb_object_keys(deadlines) AS excluded(worker_id)
    JOIN workers w USING (worker_id)
    WHERE w.disabled_at IS NULL
      AND badhost_deadline(deadlines, generations, w.worker_id, w.badhost_generation)
          > statement_timestamp()
$$;

-- Invalidating even one supporting worker invalidates the all-workers diagnosis.
-- Liveness and policy aren't recomputed here, so only use recent classifications.
CREATE FUNCTION badhost_wait_seconds(
    deadlines jsonb, generations jsonb, support jsonb, checked_at timestamptz
) RETURNS bigint
LANGUAGE sql STABLE
AS $$
    SELECT CASE WHEN bool_and((current_deadline > statement_timestamp()) IS TRUE)
                THEN ceil(extract(epoch FROM min(current_deadline) - statement_timestamp()))::bigint
           END
    FROM jsonb_each_text(support) AS excluded(worker_id, generation)
    LEFT JOIN workers w ON w.worker_id = excluded.worker_id
        AND w.disabled_at IS NULL AND w.badhost_generation = excluded.generation::bigint
    CROSS JOIN LATERAL (
        SELECT CASE WHEN w.worker_id IS NOT NULL
                    THEN badhost_deadline(deadlines, generations, w.worker_id, w.badhost_generation)
               END AS current_deadline
    ) AS deadline
    WHERE checked_at > statement_timestamp() - interval '30 seconds'
$$;
