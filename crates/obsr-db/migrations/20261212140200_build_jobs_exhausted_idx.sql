-- no-transaction
-- If a failed migration leaves the index behind, run
-- DROP INDEX CONCURRENTLY build_jobs_exhausted_idx; before retrying.
CREATE INDEX CONCURRENTLY build_jobs_exhausted_idx ON build_jobs (arch, id)
    WHERE state = 'scheduled' AND attempt >= max_attempts;
