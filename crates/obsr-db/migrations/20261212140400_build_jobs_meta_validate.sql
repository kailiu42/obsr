SET LOCAL lock_timeout = '5s';

ALTER TABLE build_jobs VALIDATE CONSTRAINT build_jobs_meta_check;
