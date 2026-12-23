SET LOCAL lock_timeout = '2s';

ALTER TABLE build_jobs
    VALIDATE CONSTRAINT build_jobs_recipe_max_jobs_check,
    VALIDATE CONSTRAINT build_jobs_wait_reason_check;
