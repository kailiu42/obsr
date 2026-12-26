-- no-transaction
-- If a failed migration leaves the index behind, run
-- DROP INDEX CONCURRENTLY build_jobs_yocto_active_idx; before retrying.
CREATE INDEX CONCURRENTLY build_jobs_yocto_active_idx ON build_jobs (id)
    WHERE kind = 'yocto_build' AND state IN ('dispatched', 'building');
