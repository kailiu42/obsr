SET LOCAL lock_timeout = '5s';

ALTER TABLE build_jobs
    ADD COLUMN kind text NOT NULL DEFAULT 'package',
    ADD COLUMN task_spec jsonb,
    ADD CONSTRAINT build_jobs_payload_check CHECK (
        (kind = 'package' AND buildinfo IS NOT NULL AND task_spec IS NULL)
        OR (kind = 'yocto_build' AND buildinfo IS NULL
            AND task_spec IS NOT NULL AND jsonb_typeof(task_spec) = 'object')
    ) NOT VALID,
    ALTER COLUMN buildinfo DROP NOT NULL;

ALTER TABLE storage_shards
    DROP CONSTRAINT storage_shards_kind_check,
    ADD CONSTRAINT storage_shards_kind_check CHECK (kind IN ('src', 'repo', 'cache')) NOT VALID;
