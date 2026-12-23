SET LOCAL lock_timeout = '2s';

ALTER TABLE build_jobs
    VALIDATE CONSTRAINT build_jobs_retry_jobs_cap_check,
    VALIDATE CONSTRAINT build_jobs_wait_reason_check;
