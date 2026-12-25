SET LOCAL lock_timeout = '5s';

-- Volume recovery needs proof of commit even when no units were adopted and
-- terminal job retention has removed the job and its full replay receipt.
CREATE TABLE yocto_import_commits (
    job_id bigint PRIMARY KEY CHECK (job_id > 0),
    attempt integer NOT NULL CHECK (attempt > 0),
    lease_id bigint NOT NULL CHECK (lease_id > 0),
    repo_shard_id bigint NOT NULL,
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    FOREIGN KEY (repository_id, arch) REFERENCES yocto_targets (repository_id, arch)
        ON DELETE CASCADE
);

CREATE INDEX yocto_import_commits_target_idx ON yocto_import_commits (repository_id, arch);

-- Preserve successful receipts that still exist at upgrade. Lost-job receipts
-- have no committed import lease and must not authorize volume recovery.
INSERT INTO yocto_import_commits (job_id, attempt, lease_id, repo_shard_id, repository_id, arch)
SELECT s.job_id, s.attempt, s.lease_id, j.repo_shard_id, j.repository_id, j.arch
FROM yocto_job_settlements s JOIN build_jobs j ON j.id = s.job_id
WHERE s.lease_id IS NOT NULL;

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
