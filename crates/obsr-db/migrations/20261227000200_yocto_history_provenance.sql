SET LOCAL lock_timeout = '5s';

-- Retention of jobs, plans, and source records must not erase history. A
-- missing source proof is distinct from an empty set of extra layers.
CREATE TABLE yocto_history_provenance (
    job_id bigint NOT NULL CHECK (job_id > 0),
    attempt integer NOT NULL CHECK (attempt > 0),
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    adopted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz NOT NULL,
    plan_id bigint NOT NULL CHECK (plan_id > 0),
    plan_digest text COLLATE "C" NOT NULL CHECK (plan_digest ~ '^[0-9a-f]{64}$'),
    config_rev bigint CHECK (config_rev > 0),
    sources jsonb CHECK (sources IS NULL OR (config_rev IS NOT NULL AND jsonb_typeof(sources) = 'object')),
    PRIMARY KEY (job_id, attempt),
    UNIQUE (repository_id, arch, job_id, attempt, adopted_at, plan_id),
    FOREIGN KEY (repository_id, arch) REFERENCES yocto_targets (repository_id, arch)
        ON DELETE CASCADE
);

CREATE TRIGGER yocto_history_provenance_immutable BEFORE UPDATE ON yocto_history_provenance
    FOR EACH ROW EXECUTE FUNCTION reject_yocto_source_update();

-- A NULL adoption time leaves existing rows unlinked; nothing is backfilled
-- from today's job, plan or layer state. Otherwise the FK guarantees the row
-- names the same target, attempt, plan and adoption instant as its provenance.
ALTER TABLE yocto_unit_history
    ADD COLUMN adopted_at timestamptz,
    ADD COLUMN recipe_version text CHECK (recipe_version <> ''),
    ADD FOREIGN KEY (repository_id, arch, job_id, attempt, adopted_at, plan_id)
        REFERENCES yocto_history_provenance (repository_id, arch, job_id, attempt, adopted_at, plan_id)
        ON DELETE CASCADE;

CREATE INDEX yocto_unit_history_success_idx
    ON yocto_unit_history (repository_id, arch, unit, adopted_at DESC NULLS LAST,
                          job_id DESC, attempt DESC)
    WHERE status = 'succeeded';
