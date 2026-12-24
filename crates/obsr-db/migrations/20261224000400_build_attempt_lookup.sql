SET LOCAL lock_timeout = '2s';

-- PostgreSQL does not support concurrent creation on partitioned parents.
-- Keep exact attempt lookups from scanning each retained history partition.
CREATE INDEX build_job_history_attempt_idx
    ON build_job_history (job_id, attempt, finished_at DESC);
