SET LOCAL lock_timeout = '2s';

CREATE TABLE build_resource_telemetry (
    finished_at timestamptz NOT NULL,
    job_id bigint NOT NULL,
    attempt integer NOT NULL CHECK (attempt > 0),
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    package_name text COLLATE "C" NOT NULL,
    srcmd5 text NOT NULL,
    versrel text NOT NULL,
    recipe_type text,
    execution_class text,
    worker_id text COLLATE "C" NOT NULL,
    resource_grant jsonb,
    shadow_grant jsonb,
    decision jsonb,
    outcome text NOT NULL,
    failure_class text,
    evidence text CHECK (octet_length(evidence) <= 4096),
    main_wall_ms bigint CHECK (main_wall_ms >= 0),
    main_cpu_ms bigint CHECK (main_cpu_ms >= 0),
    setup_ms bigint CHECK (setup_ms >= 0),
    post_ms bigint CHECK (post_ms >= 0),
    working_set_peak bigint CHECK (working_set_peak >= 0),
    memory_peak bigint CHECK (memory_peak >= 0),
    disk_peak bigint CHECK (disk_peak >= 0),
    oom_kills bigint CHECK (oom_kills >= 0),
    quality smallint,
    metadata jsonb,
    folded boolean NOT NULL DEFAULT false,
    PRIMARY KEY (finished_at, job_id, attempt)
) PARTITION BY RANGE (finished_at);

CREATE INDEX build_resource_telemetry_package_idx
    ON build_resource_telemetry (repository_id, arch, package_name, finished_at DESC);
CREATE INDEX build_resource_telemetry_pending_idx
    ON build_resource_telemetry (finished_at, job_id, attempt) WHERE NOT folded;

CREATE TABLE build_resource_telemetry_default PARTITION OF build_resource_telemetry DEFAULT;

CREATE FUNCTION delete_repository_resource_telemetry() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM build_resource_telemetry WHERE repository_id = OLD.id;
    RETURN OLD;
END;
$$;

-- Result commits lock the job before writing telemetry. Wait for the job
-- cascade (the RI_ConstraintTrigger_* triggers) before touching telemetry.
CREATE TRIGGER repositories_resource_telemetry_delete
    AFTER DELETE ON repositories
    FOR EACH ROW EXECUTE FUNCTION delete_repository_resource_telemetry();

CREATE TABLE package_resource_profiles (
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    arch text COLLATE "C" NOT NULL,
    package_name text COLLATE "C" NOT NULL,
    model_version integer NOT NULL,
    samples jsonb NOT NULL,
    serial_ms double precision,
    parallel_ms double precision,
    mem_base double precision,
    mem_per_job double precision,
    disk_bound double precision,
    mem_floor bigint,
    race_cap integer,
    confidence double precision,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (repository_id, arch, package_name)
);

CREATE TABLE resource_policies (
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    package_id bigint,
    isolation_policy text CHECK (isolation_policy IN ('any', 'vm', 'kvm')),
    worker_pool text COLLATE "C",
    capabilities text[] COLLATE "C" NOT NULL DEFAULT '{}',
    max_jobs integer CHECK (max_jobs >= 1),
    cap_cpu bigint CHECK (cap_cpu > 0),
    cap_memory bigint CHECK (cap_memory > 0),
    cap_disk bigint CHECK (cap_disk > 0),
    updated_by bigint NOT NULL REFERENCES users (id),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE NULLS NOT DISTINCT (project_id, package_id),
    FOREIGN KEY (package_id, project_id) REFERENCES packages (id, project_id) ON DELETE CASCADE
);

CREATE TABLE resource_capabilities (
    name text COLLATE "C" PRIMARY KEY
);

CREATE TABLE dispatch_reservations (
    worker_id text COLLATE "C" PRIMARY KEY REFERENCES workers (worker_id) ON DELETE CASCADE,
    job_id bigint NOT NULL UNIQUE REFERENCES build_jobs (id) ON DELETE CASCADE,
    generation bigint GENERATED ALWAYS AS IDENTITY NOT NULL,
    reserved jsonb NOT NULL,
    starts_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
