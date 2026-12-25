SET LOCAL lock_timeout = '5s';

CREATE TABLE yocto_targets (
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    arch text COLLATE "C" NOT NULL REFERENCES architectures (name),
    requested_generation bigint NOT NULL DEFAULT 0 CHECK (requested_generation >= 0),
    settle_seq bigint NOT NULL DEFAULT 0 CHECK (settle_seq >= 0),
    current_plan_id bigint,
    PRIMARY KEY (repository_id, arch)
);

CREATE TABLE yocto_contexts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    digest text COLLATE "C" NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    inputs jsonb NOT NULL CHECK (jsonb_typeof(inputs) = 'object'),
    FOREIGN KEY (repository_id, arch) REFERENCES yocto_targets (repository_id, arch)
        ON DELETE CASCADE,
    UNIQUE (repository_id, arch, digest),
    UNIQUE (id, repository_id, arch)
);

CREATE TRIGGER yocto_contexts_immutable BEFORE UPDATE ON yocto_contexts
    FOR EACH ROW EXECUTE FUNCTION reject_yocto_source_update();

CREATE SEQUENCE yocto_task_lease_seq AS bigint NO CYCLE;

CREATE TABLE yocto_tasks (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('resolve', 'plan', 'fetch')),
    context_id bigint NOT NULL,
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    state text COLLATE "C" NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'running', 'succeeded', 'failed', 'cancelled')),
    max_attempts integer NOT NULL CHECK (max_attempts > 0),
    attempt integer NOT NULL DEFAULT 0 CHECK (attempt BETWEEN 0 AND max_attempts),
    lease_id bigint CHECK (lease_id > 0),
    lease_expires_at timestamptz,
    generation bigint CHECK (generation > 0),
    settled_at bigint CHECK (settled_at >= 0),
    output jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (context_id, repository_id, arch)
        REFERENCES yocto_contexts (id, repository_id, arch) ON DELETE CASCADE,
    UNIQUE (id, context_id, repository_id, arch),
    CHECK ((state = 'running') = (lease_id IS NOT NULL)
        AND (lease_id IS NOT NULL) = (lease_expires_at IS NOT NULL)
        AND (state IN ('pending', 'cancelled') OR attempt > 0)),
    CHECK ((kind = 'plan') = (generation IS NOT NULL)
        AND (generation IS NOT NULL) = (settled_at IS NOT NULL))
);

CREATE UNIQUE INDEX yocto_tasks_active_plan_idx ON yocto_tasks (repository_id, arch)
    WHERE kind = 'plan' AND state IN ('pending', 'running');
CREATE INDEX yocto_tasks_pending_idx ON yocto_tasks (kind, id) WHERE state = 'pending';
CREATE INDEX yocto_tasks_expiry_idx ON yocto_tasks (lease_expires_at, id) WHERE state = 'running';
CREATE INDEX yocto_tasks_context_idx ON yocto_tasks (context_id);

CREATE TABLE yocto_plans (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    context_id bigint NOT NULL,
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    epoch bigint NOT NULL CHECK (epoch > 0),
    generation bigint NOT NULL CHECK (generation > 0),
    settled_at bigint NOT NULL CHECK (settled_at >= 0),
    task_id bigint NOT NULL UNIQUE,
    blob_sha256 text COLLATE "C" CHECK (blob_sha256 ~ '^[0-9a-f]{64}$'),
    failure jsonb CHECK (jsonb_typeof(failure) = 'object'),
    stats jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(stats) = 'object'),
    dispatched boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (task_id, context_id, repository_id, arch)
        REFERENCES yocto_tasks (id, context_id, repository_id, arch) ON DELETE CASCADE,
    UNIQUE (repository_id, arch, generation),
    UNIQUE (id, repository_id, arch),
    CHECK ((blob_sha256 IS NOT NULL) <> (failure IS NOT NULL))
);

CREATE INDEX yocto_plans_retention_idx ON yocto_plans (repository_id, id DESC);

ALTER TABLE yocto_targets ADD FOREIGN KEY (current_plan_id, repository_id, arch)
    REFERENCES yocto_plans (id, repository_id, arch);

CREATE TABLE yocto_plan_units (
    plan_id bigint NOT NULL REFERENCES yocto_plans (id) ON DELETE CASCADE,
    unit text COLLATE "C" NOT NULL CHECK (unit <> ''),
    pn text COLLATE "C" NOT NULL CHECK (pn <> ''),
    layer text COLLATE "C" NOT NULL CHECK (layer <> ''),
    recipe_path text COLLATE "C" NOT NULL CHECK (recipe_path <> ''),
    appends jsonb NOT NULL CHECK (jsonb_typeof(appends) = 'array'),
    signature text COLLATE "C" NOT NULL CHECK (signature ~ '^[0-9a-f]{64}$'),
    reason jsonb CHECK (octet_length(reason::text) <= 8192),
    PRIMARY KEY (plan_id, unit)
);

CREATE TABLE yocto_job_units (
    job_id bigint NOT NULL REFERENCES build_jobs (id) ON DELETE CASCADE,
    plan_id bigint NOT NULL,
    unit text COLLATE "C" NOT NULL,
    expected_signature text COLLATE "C" NOT NULL CHECK (expected_signature ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (job_id, unit),
    FOREIGN KEY (plan_id, unit) REFERENCES yocto_plan_units (plan_id, unit) ON DELETE CASCADE
);

CREATE INDEX yocto_job_units_plan_idx ON yocto_job_units (plan_id, job_id);

-- Keep the receipt with the originating job, independently of plan retention.
CREATE TABLE yocto_job_settlements (
    job_id bigint PRIMARY KEY REFERENCES build_jobs (id) ON DELETE CASCADE,
    attempt integer NOT NULL CHECK (attempt >= 0),
    lease_id bigint CHECK (lease_id > 0),
    submission jsonb CHECK (jsonb_typeof(submission) = 'object'),
    CHECK ((lease_id IS NOT NULL) = (submission IS NOT NULL))
);

CREATE TABLE yocto_unit_results (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    unit text COLLATE "C" NOT NULL CHECK (unit <> ''),
    plan_id bigint NOT NULL,
    job_id bigint NOT NULL,
    job_attempt integer NOT NULL CHECK (job_attempt >= 0),
    expected_signature text COLLATE "C" NOT NULL CHECK (expected_signature ~ '^[0-9a-f]{64}$'),
    actual_signature text COLLATE "C" CHECK (actual_signature ~ '^[0-9a-f]{64}$'),
    status text COLLATE "C" NOT NULL CHECK (status IN ('succeeded', 'failed', 'blocked', 'finished')),
    details text,
    last_success_signature text COLLATE "C" CHECK (last_success_signature ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (repository_id, arch, unit),
    FOREIGN KEY (repository_id, arch) REFERENCES yocto_targets (repository_id, arch)
        ON DELETE CASCADE,
    FOREIGN KEY (plan_id, repository_id, arch) REFERENCES yocto_plans (id, repository_id, arch)
);

CREATE INDEX yocto_unit_results_plan_idx ON yocto_unit_results (plan_id);

-- A publisher keeps one pin per referenced plan and immutable snapshot.
CREATE TABLE yocto_plan_publication_refs (
    plan_id bigint NOT NULL,
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    snapshot text COLLATE "C" NOT NULL CHECK (snapshot ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$'),
    PRIMARY KEY (plan_id, repository_id, arch, snapshot),
    FOREIGN KEY (repository_id, arch) REFERENCES yocto_targets (repository_id, arch)
        ON DELETE CASCADE,
    FOREIGN KEY (plan_id, repository_id, arch) REFERENCES yocto_plans (id, repository_id, arch)
);

CREATE INDEX yocto_plan_publication_snapshot_idx
    ON yocto_plan_publication_refs (repository_id, arch, snapshot);

CREATE TABLE yocto_downloads (
    task_id bigint NOT NULL REFERENCES yocto_tasks (id) ON DELETE CASCADE,
    domain_id bigint NOT NULL REFERENCES yocto_domains (id),
    filename text COLLATE "C" NOT NULL CHECK (filename <> ''),
    sha256 text COLLATE "C" NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CHECK (size >= 0),
    source_host text COLLATE "C" NOT NULL CHECK (source_host <> ''),
    source_port integer NOT NULL CHECK (source_port BETWEEN 1 AND 65535),
    private boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (task_id, filename)
);

CREATE INDEX yocto_downloads_domain_blob_idx ON yocto_downloads (domain_id, sha256);
