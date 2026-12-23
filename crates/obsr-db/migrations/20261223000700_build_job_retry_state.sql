SET LOCAL lock_timeout = '2s';

ALTER TABLE build_jobs
    ADD COLUMN weak_retry_used boolean NOT NULL DEFAULT false,
    ADD COLUMN race_retry_used boolean NOT NULL DEFAULT false,
    ADD COLUMN retry_jobs_cap integer,
    ADD CONSTRAINT build_jobs_retry_jobs_cap_check CHECK (retry_jobs_cap > 0) NOT VALID,
    DROP CONSTRAINT build_jobs_wait_reason_check,
    ADD CONSTRAINT build_jobs_wait_reason_check
        CHECK (wait_reason IN ('no_worker', 'isolation', 'worker_pool', 'capabilities', 'combined', 'capacity'))
        NOT VALID;
