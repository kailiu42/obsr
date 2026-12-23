SET LOCAL lock_timeout = '2s';

ALTER TABLE build_jobs
    ADD COLUMN recipe_type text,
    ADD COLUMN recipe_max_jobs integer,
    ADD COLUMN wait_reason text,
    ADD CONSTRAINT build_jobs_recipe_max_jobs_check CHECK (recipe_max_jobs > 0) NOT VALID,
    ADD CONSTRAINT build_jobs_wait_reason_check
        CHECK (wait_reason IN ('no_worker', 'isolation', 'worker_pool', 'capabilities', 'combined'))
        NOT VALID;
