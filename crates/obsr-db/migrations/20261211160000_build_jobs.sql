SET LOCAL lock_timeout = '5s';

CREATE SEQUENCE build_job_lease_seq AS bigint NO CYCLE;

CREATE TABLE build_jobs (
    id bigint GENERATED ALWAYS AS IDENTITY,
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    package_name text COLLATE "C" NOT NULL,
    repo_shard_id bigint NOT NULL,
    job_name text NOT NULL,
    srcmd5 text NOT NULL,
    verifymd5 text,
    rev text,
    versrel text NOT NULL,
    bcnt integer NOT NULL,
    reason text,
    buildinfo text NOT NULL,
    constraints text,
    sign boolean NOT NULL DEFAULT false,
    epoch bigint NOT NULL,
    dispatch_score double precision NOT NULL DEFAULT 0,
    state text NOT NULL DEFAULT 'scheduled',
    attempt integer NOT NULL DEFAULT 0,
    lease_id bigint,
    lease_expires_at timestamptz,
    worker_id text,
    session_id text,
    host_arch text,
    cancel_requested_at timestamptz,
    cancel_mode text,
    result text,
    manifest jsonb,
    manifest_digest bytea,
    committed_lease_id bigint,
    failure_reason text,
    ready_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    dispatched_at timestamptz,
    started_at timestamptz,
    committed_at timestamptz,
    finished_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),

    CONSTRAINT build_jobs_pkey PRIMARY KEY (id),
    CONSTRAINT build_jobs_repository_fkey FOREIGN KEY (repository_id)
        REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT build_jobs_arch_fkey FOREIGN KEY (arch) REFERENCES architectures (name),
    CONSTRAINT build_jobs_repo_shard_fkey FOREIGN KEY (repo_shard_id) REFERENCES storage_shards (id),
    CONSTRAINT build_jobs_epoch_check CHECK (epoch > 0),
    CONSTRAINT build_jobs_bcnt_check CHECK (bcnt >= 0),
    CONSTRAINT build_jobs_score_check CHECK (
        dispatch_score > '-Infinity'::float8 AND dispatch_score < 'Infinity'::float8
    ),
    CONSTRAINT build_jobs_state_check CHECK (
        state IN ('scheduled', 'dispatched', 'building', 'signing', 'finished', 'done', 'cancelled', 'failed')
    ),
    CONSTRAINT build_jobs_attempt_check CHECK (
        attempt >= 0 AND (attempt > 0 OR state IN ('scheduled', 'cancelled', 'failed'))
    ),
    CONSTRAINT build_jobs_lease_check CHECK (
        (state IN ('dispatched', 'building')) = (lease_id IS NOT NULL)
        AND (lease_id IS NOT NULL) = (lease_expires_at IS NOT NULL)
        AND (lease_id IS NOT NULL) = (session_id IS NOT NULL)
        AND lease_id > 0
    ),
    CONSTRAINT build_jobs_cancel_check CHECK (
        (cancel_requested_at IS NOT NULL) = (cancel_mode IS NOT NULL)
        AND cancel_mode IN ('kill', 'discard', 'badhost')
    ),
    CONSTRAINT build_jobs_result_check CHECK (
        (state IN ('signing', 'finished', 'done')) = (result IS NOT NULL)
        AND result IN ('succeeded', 'failed', 'unchanged', 'genbuildreqs')
        AND (result IS NULL OR (committed_lease_id IS NOT NULL AND finished_at IS NOT NULL))
    ),
    CONSTRAINT build_jobs_commit_check CHECK (
        (committed_lease_id IS NOT NULL) = (manifest_digest IS NOT NULL)
        AND (committed_lease_id IS NOT NULL) = (committed_at IS NOT NULL)
        AND (committed_lease_id IS NOT NULL) = (manifest IS NOT NULL)
        AND committed_lease_id > 0 AND octet_length(manifest_digest) = 32
        AND jsonb_typeof(manifest) = 'array'
        AND (committed_lease_id IS NULL OR lease_id IS NULL)
    )
);

CREATE INDEX build_jobs_repository_idx ON build_jobs (repository_id);
CREATE INDEX build_jobs_dispatch_idx ON build_jobs (arch, dispatch_score DESC, id)
    WHERE state = 'scheduled';
CREATE UNIQUE INDEX build_jobs_runnable_key ON build_jobs (repository_id, arch, package_name)
    WHERE state IN ('scheduled', 'dispatched', 'building');
CREATE INDEX build_jobs_expiring_idx ON build_jobs (lease_expires_at, id)
    WHERE state IN ('dispatched', 'building');
CREATE INDEX build_jobs_worker_idx ON build_jobs (worker_id)
    WHERE state IN ('dispatched', 'building');
CREATE INDEX build_jobs_import_idx ON build_jobs (repo_shard_id, id)
    WHERE state = 'finished';
CREATE INDEX build_jobs_terminal_idx ON build_jobs (updated_at)
    WHERE state IN ('done', 'cancelled', 'failed');

CREATE FUNCTION check_build_jobs_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.attempt < OLD.attempt
        OR (NEW.lease_id IS NOT NULL AND OLD.lease_id IS NOT NULL AND NEW.lease_id < OLD.lease_id)
        OR (NEW.state <> OLD.state AND NOT CASE OLD.state
            WHEN 'scheduled' THEN NEW.state IN ('dispatched', 'cancelled', 'failed')
            WHEN 'dispatched' THEN NEW.state IN ('building', 'scheduled', 'signing', 'finished', 'cancelled')
            WHEN 'building' THEN NEW.state IN ('scheduled', 'signing', 'finished', 'cancelled')
            WHEN 'signing' THEN NEW.state IN ('finished', 'cancelled')
            WHEN 'finished' THEN NEW.state IN ('done', 'cancelled', 'failed')
            ELSE false
        END)
    THEN
        RAISE check_violation USING CONSTRAINT = 'build_jobs_transition',
            MESSAGE = 'invalid build job transition';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER build_jobs_transition BEFORE UPDATE ON build_jobs
    FOR EACH ROW EXECUTE FUNCTION check_build_jobs_transition();
