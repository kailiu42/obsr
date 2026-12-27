SET LOCAL lock_timeout = '5s';

-- The original count survives job pruning. It is unknown for pre-upgrade waves.
ALTER TABLE yocto_plans ADD COLUMN dispatched_job_count bigint
    CHECK (dispatched_job_count IS NULL OR (dispatched_job_count > 0 AND dispatched));
