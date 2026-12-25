SET LOCAL lock_timeout = '5s';

-- Per-attempt import provenance, independent of mutable target results and
-- job/plan retention. Keep the originating IDs and pinned signature as data.
CREATE TABLE yocto_unit_history (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    job_id bigint NOT NULL CHECK (job_id > 0),
    attempt integer NOT NULL CHECK (attempt >= 0),
    unit text COLLATE "C" NOT NULL CHECK (unit <> ''),
    plan_id bigint NOT NULL CHECK (plan_id > 0),
    expected_signature text COLLATE "C" NOT NULL CHECK (expected_signature ~ '^[0-9a-f]{64}$'),
    actual_signature text COLLATE "C" CHECK (actual_signature ~ '^[0-9a-f]{64}$'),
    status text COLLATE "C" NOT NULL CHECK (status IN ('succeeded', 'failed', 'blocked', 'finished')),
    details text,
    PRIMARY KEY (job_id, attempt, unit),
    FOREIGN KEY (repository_id, arch) REFERENCES yocto_targets (repository_id, arch)
        ON DELETE CASCADE
);

CREATE INDEX yocto_unit_history_target_idx ON yocto_unit_history (repository_id, arch);

-- Verified staging artifacts attributed to their producing unit and attempt.
-- A staging path has at most one owner within the attempt.
CREATE TABLE yocto_import_artifacts (
    job_id bigint NOT NULL,
    attempt integer NOT NULL,
    unit text COLLATE "C" NOT NULL,
    path text COLLATE "C" NOT NULL CHECK (path <> ''),
    sha256 text COLLATE "C" NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CHECK (size >= 0),
    PRIMARY KEY (job_id, attempt, path),
    FOREIGN KEY (job_id, attempt, unit) REFERENCES yocto_unit_history (job_id, attempt, unit)
        ON DELETE CASCADE
);

CREATE INDEX yocto_import_artifacts_unit_idx ON yocto_import_artifacts (job_id, attempt, unit);
