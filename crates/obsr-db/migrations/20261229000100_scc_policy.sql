SET LOCAL lock_timeout = '5s';

CREATE TABLE scc_project_policy (
    project_id bigint PRIMARY KEY REFERENCES projects (id),
    revision bigint NOT NULL CHECK (revision > 0),
    effective_revision bigint NOT NULL CHECK (effective_revision BETWEEN 0 AND revision),
    options jsonb NOT NULL CHECK (jsonb_typeof(options) = 'object')
);

CREATE TABLE scc_project_policy_audit (
    project_id bigint NOT NULL REFERENCES scc_project_policy (project_id),
    revision bigint NOT NULL CHECK (revision > 0),
    actor text NOT NULL,
    before_options jsonb NOT NULL CHECK (jsonb_typeof(before_options) = 'object'),
    after_options jsonb NOT NULL CHECK (jsonb_typeof(after_options) = 'object'),
    changed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, revision)
);
