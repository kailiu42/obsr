SET LOCAL lock_timeout = '5s';

-- Recording an input reference alone does not bind a legacy job's downloads.
ALTER TABLE build_jobs
    ADD COLUMN stable_inputs_bound boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT build_jobs_stable_inputs_bound_check CHECK (
        NOT stable_inputs_bound OR (kind = 'package' AND scc_generation IS NULL)
    );

-- Retain the latest effective attempt independently of job/history retention.
CREATE TABLE stable_job_input_baseline (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    member text COLLATE "C" NOT NULL,
    job_id bigint NOT NULL CHECK (job_id > 0),
    attempt integer NOT NULL CHECK (attempt > 0),
    outcome text NOT NULL CHECK (outcome IN ('succeeded', 'unchanged')),
    finished_at timestamptz NOT NULL,
    input_job_id bigint REFERENCES scc_job_input (job_id) CHECK (input_job_id = job_id),
    PRIMARY KEY (repository_id, arch, member),
    FOREIGN KEY (repository_id, arch)
        REFERENCES repository_architectures (repository_id, arch) ON DELETE CASCADE
);

CREATE INDEX stable_job_input_baseline_input_idx
    ON stable_job_input_baseline (input_job_id) WHERE input_job_id IS NOT NULL;

-- Reordering retained architectures must not delete their target identities.
ALTER TABLE repository_architectures
    DROP CONSTRAINT repository_architectures_position_key,
    ADD CONSTRAINT repository_architectures_position_key
        UNIQUE (repository_id, position) DEFERRABLE;
