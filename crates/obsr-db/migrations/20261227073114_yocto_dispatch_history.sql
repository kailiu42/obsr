SET LOCAL lock_timeout = '5s';

ALTER TABLE yocto_targets
    ADD COLUMN rebuild_generation bigint NOT NULL DEFAULT 0
        CHECK (rebuild_generation BETWEEN 0 AND requested_generation),
    ADD COLUMN dispatch_rebuild_generation bigint NOT NULL DEFAULT 0
        CHECK (dispatch_rebuild_generation BETWEEN 0 AND rebuild_generation),
    ADD COLUMN dispatch_precise_waves bigint NOT NULL DEFAULT 0 CHECK (dispatch_precise_waves >= 0),
    ADD COLUMN dispatch_batch_rounds bigint NOT NULL DEFAULT 0 CHECK (dispatch_batch_rounds >= 0),
    ADD COLUMN dispatch_fell_back boolean NOT NULL DEFAULT false,
    -- A context ID is historical evidence, not a pin on the plan or context.
    ADD COLUMN last_success_context_id bigint CHECK (last_success_context_id > 0),
    -- Existing targets lack a complete baseline; new targets can observe every wave.
    ADD COLUMN dispatch_history_complete boolean NOT NULL DEFAULT false;

ALTER TABLE yocto_targets ALTER COLUMN dispatch_history_complete SET DEFAULT true;

-- Only a pending request newer than the installed plan proves an upcoming
-- rebuild boundary. Older requests may already belong to the unknown cycle.
UPDATE yocto_targets t
SET rebuild_generation = pending.generation
FROM (
    SELECT repository_id, arch, max(generation) AS generation
    FROM yocto_rebuild_requests
    GROUP BY repository_id, arch
) pending
WHERE t.repository_id = pending.repository_id AND t.arch = pending.arch
  AND pending.generation > COALESCE((
      SELECT generation FROM yocto_plans WHERE id = t.current_plan_id
  ), 0);

ALTER TABLE yocto_plans
    ADD COLUMN wave_mode text COLLATE "C"
        CHECK (wave_mode IS NULL OR (dispatched AND wave_mode IN ('precise', 'batch'))),
    ADD COLUMN wave_mode_reason jsonb CHECK (jsonb_typeof(wave_mode_reason) = 'string'),
    ADD COLUMN wave_enqueued_at timestamptz,
    ADD COLUMN wave_settled_job_count bigint,
    ADD COLUMN wave_completed_at timestamptz,
    ADD CHECK (
        (wave_mode IS NULL AND wave_mode_reason IS NULL AND wave_enqueued_at IS NULL
            AND wave_settled_job_count IS NULL AND wave_completed_at IS NULL)
        OR
        (wave_mode IS NOT NULL AND wave_enqueued_at IS NOT NULL AND dispatched_job_count IS NOT NULL
            AND wave_settled_job_count IS NOT NULL
            AND wave_settled_job_count BETWEEN 0 AND dispatched_job_count
            AND (wave_completed_at IS NOT NULL) = (wave_settled_job_count = dispatched_job_count))
    );
