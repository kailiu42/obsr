SET LOCAL lock_timeout = '2s';

ALTER TABLE build_jobs
    VALIDATE CONSTRAINT build_jobs_tail_seconds_check,
    VALIDATE CONSTRAINT build_jobs_resource_retries_check;
