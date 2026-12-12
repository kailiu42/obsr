SET LOCAL lock_timeout = '5s';

ALTER TABLE build_jobs
    VALIDATE CONSTRAINT build_jobs_attempt_limit_check,
    VALIDATE CONSTRAINT build_jobs_badhosts_check;
