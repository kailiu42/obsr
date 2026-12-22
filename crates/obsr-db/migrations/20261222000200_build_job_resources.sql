SET LOCAL lock_timeout = '2s';

ALTER TABLE build_jobs
    ADD COLUMN tail_seconds bigint,
    ADD COLUMN resource_grant jsonb,
    ADD COLUMN resource_retries integer NOT NULL DEFAULT 0,
    ADD COLUMN resource_floor jsonb,
    ADD CONSTRAINT build_jobs_tail_seconds_check CHECK (tail_seconds >= 0) NOT VALID,
    ADD CONSTRAINT build_jobs_resource_retries_check
        CHECK (resource_retries BETWEEN 0 AND 3) NOT VALID;
