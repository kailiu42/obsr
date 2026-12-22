SET LOCAL lock_timeout = '5s';

CREATE TABLE scm_sources (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    package_id bigint,
    url text NOT NULL,
    repository_url text NOT NULL,
    git_ref text,
    fixed_ref boolean NOT NULL,
    credential_name text,
    state text NOT NULL DEFAULT 'pending',
    rerun boolean NOT NULL DEFAULT false,
    failures bigint NOT NULL DEFAULT 0,
    attempt integer NOT NULL DEFAULT 0,
    run_at timestamptz DEFAULT clock_timestamp(),
    lease_owner text,
    lease_expires_at timestamptz,
    current_commit text,
    checked_at timestamptz,
    synced_at timestamptz,
    last_error_code text,
    last_error_detail text,
    UNIQUE NULLS NOT DISTINCT (project_id, package_id),
    FOREIGN KEY (package_id, project_id) REFERENCES packages (id, project_id) ON DELETE CASCADE,
    CONSTRAINT scm_sources_state_check CHECK (state IN ('pending', 'running', 'idle', 'failed')),
    CONSTRAINT scm_sources_shape_check CHECK (
        (state = 'pending') = (run_at IS NOT NULL)
        AND (state = 'running') = (lease_owner IS NOT NULL)
        AND (state = 'running') = (lease_expires_at IS NOT NULL)
        AND (NOT rerun OR state = 'running')
        AND (NOT fixed_ref OR git_ref IS NOT NULL)
        AND failures >= 0 AND attempt >= 0
        AND (state <> 'running' OR attempt > 0)
        AND (state NOT IN ('idle', 'failed') OR checked_at IS NOT NULL)
        AND (state <> 'failed' OR last_error_code IS NOT NULL)
        AND (current_commit IS NULL) = (synced_at IS NULL)
        AND (last_error_code IS NULL OR last_error_code IN
            ('fetch_rejected', 'fetch_failed', 'storage', 'invalid_result', 'lock', 'lease_expired'))
        AND (last_error_code IS NULL) = (last_error_detail IS NULL)
        AND (last_error_detail IS NULL OR octet_length(last_error_detail) <= 256)
    )
);

CREATE INDEX scm_sources_pending_idx ON scm_sources (run_at, id) WHERE state = 'pending';
CREATE INDEX scm_sources_expired_idx ON scm_sources (lease_expires_at, id) WHERE state = 'running';
CREATE INDEX scm_sources_due_idx ON scm_sources (checked_at, id)
    WHERE state IN ('idle', 'failed') AND NOT fixed_ref;
