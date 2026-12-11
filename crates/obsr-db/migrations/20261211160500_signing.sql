SET LOCAL lock_timeout = '5s';

CREATE TABLE signing_keys (
    id bigint GENERATED ALWAYS AS IDENTITY,
    project_id bigint,
    fingerprint text COLLATE "C" NOT NULL,
    algorithm text NOT NULL,
    key_size integer NOT NULL,
    user_id text NOT NULL,
    public_key text NOT NULL,
    ssl_certificate text,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    retired_at timestamptz,
    CONSTRAINT signing_keys_pkey PRIMARY KEY (id),
    CONSTRAINT signing_keys_project_fkey FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    CONSTRAINT signing_keys_fingerprint_check CHECK (fingerprint ~ '^([0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$'),
    CONSTRAINT signing_keys_key_size_check CHECK (key_size > 0)
);

CREATE UNIQUE INDEX signing_keys_active_scope_key ON signing_keys (project_id) NULLS NOT DISTINCT
    WHERE retired_at IS NULL;
CREATE INDEX signing_keys_project_idx ON signing_keys (project_id);

CREATE TABLE signing_key_secrets (
    key_id bigint,
    kek_id text NOT NULL,
    envelope bytea NOT NULL,
    CONSTRAINT signing_key_secrets_pkey PRIMARY KEY (key_id),
    CONSTRAINT signing_key_secrets_key_fkey FOREIGN KEY (key_id) REFERENCES signing_keys (id) ON DELETE CASCADE
);

CREATE TABLE sign_tasks (
    id bigint GENERATED ALWAYS AS IDENTITY,
    job_id bigint NOT NULL,
    job_attempt integer NOT NULL,
    repo_shard_id bigint NOT NULL,
    state text NOT NULL DEFAULT 'pending',
    attempt integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 5,
    run_at timestamptz NOT NULL DEFAULT now(),
    lease_owner text,
    lease_expires_at timestamptz,
    key_fingerprint text COLLATE "C",
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    CONSTRAINT sign_tasks_pkey PRIMARY KEY (id),
    CONSTRAINT sign_tasks_job_attempt_key UNIQUE (job_id, job_attempt),
    CONSTRAINT sign_tasks_job_fkey FOREIGN KEY (job_id) REFERENCES build_jobs (id) ON DELETE CASCADE,
    CONSTRAINT sign_tasks_job_attempt_check CHECK (job_attempt > 0),
    CONSTRAINT sign_tasks_state_check CHECK (state IN ('pending', 'running', 'succeeded', 'failed', 'cancelled')),
    CONSTRAINT sign_tasks_attempt_check CHECK (
        max_attempts > 0 AND attempt BETWEEN 0 AND max_attempts
        AND (state <> 'running' OR attempt > 0)
        AND (state <> 'pending' OR attempt < max_attempts)
    ),
    CONSTRAINT sign_tasks_lease_check CHECK (
        (state = 'running') = (lease_owner IS NOT NULL) AND (state = 'running') = (lease_expires_at IS NOT NULL)
    ),
    CONSTRAINT sign_tasks_finished_check CHECK ((state IN ('succeeded', 'failed', 'cancelled')) = (finished_at IS NOT NULL)),
    CONSTRAINT sign_tasks_fingerprint_check CHECK (
        (state = 'succeeded') = (key_fingerprint IS NOT NULL)
        AND (key_fingerprint IS NULL OR key_fingerprint ~ '^([0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$')
    )
);

CREATE INDEX sign_tasks_ready_idx ON sign_tasks (repo_shard_id, run_at, id) WHERE state = 'pending';
CREATE INDEX sign_tasks_expiring_idx ON sign_tasks (lease_expires_at, id) WHERE state = 'running';
