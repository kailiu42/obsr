-- no-transaction
-- If a failed migration leaves the index behind, run
-- DROP INDEX CONCURRENTLY build_jobs_target_live_idx; before retrying.
CREATE INDEX CONCURRENTLY build_jobs_target_live_idx ON build_jobs (repository_id, arch, package_name)
    WHERE state IN ('scheduled', 'dispatched', 'building', 'signing', 'finished');
