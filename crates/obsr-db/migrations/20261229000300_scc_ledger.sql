SET LOCAL lock_timeout = '5s';

CREATE TABLE scc_generation (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    arch text COLLATE "C" NOT NULL REFERENCES architectures (name),
    policy_revision bigint NOT NULL CHECK (policy_revision >= 0),
    effective_policy_revision bigint NOT NULL
        CHECK (effective_policy_revision BETWEEN 0 AND policy_revision),
    policy jsonb NOT NULL,
    wave_limit smallint NOT NULL CHECK (wave_limit BETWEEN 1 AND 16),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (repository_id, arch, id)
);

CREATE TABLE scc_external_event (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    event_key text COLLATE "C" NOT NULL CHECK (event_key <> ''),
    generation bigint NOT NULL,
    PRIMARY KEY (repository_id, arch, event_key),
    FOREIGN KEY (repository_id, arch, generation)
        REFERENCES scc_generation (repository_id, arch, id) ON DELETE CASCADE
);

CREATE TABLE scc_run (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    generation bigint NOT NULL,
    component text COLLATE "C" NOT NULL CHECK (component <> ''),
    graph_hash text NOT NULL CHECK (graph_hash <> ''),
    wave smallint NOT NULL CHECK (wave BETWEEN 1 AND 16),
    state text NOT NULL DEFAULT 'running',
    base_view bigint,
    candidate_view bigint,
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    diagnostic jsonb,
    finished_at timestamptz,
    UNIQUE (repository_id, arch, generation, id),
    CONSTRAINT scc_run_state_check CHECK (
        state IN ('running', 'stable', 'observed', 'held', 'discarded', 'superseded', 'graph_changed', 'failed')
    ),
    CHECK ((state = 'running') = (finished_at IS NULL)),
    FOREIGN KEY (repository_id, arch, generation)
        REFERENCES scc_generation (repository_id, arch, id) ON DELETE CASCADE,
    FOREIGN KEY (repository_id, arch, base_view)
        REFERENCES repo_view (repository_id, arch, revision),
    FOREIGN KEY (repository_id, arch, candidate_view)
        REFERENCES repo_view (repository_id, arch, revision)
);

CREATE UNIQUE INDEX scc_run_active_component ON scc_run (repository_id, arch, component)
    WHERE state = 'running';
CREATE INDEX scc_run_generation_idx ON scc_run (repository_id, arch, generation);
CREATE INDEX scc_run_retention_idx ON scc_run (finished_at) WHERE finished_at IS NOT NULL;

-- Ownership survives a run's terminal state, so an old private candidate cannot
-- be attached to a new generation. Deleting the view retires its ownership too.
CREATE TABLE scc_candidate_owner (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    revision bigint NOT NULL,
    generation bigint NOT NULL,
    run_id bigint NOT NULL,
    PRIMARY KEY (repository_id, arch, revision),
    FOREIGN KEY (repository_id, arch, revision)
        REFERENCES repo_view (repository_id, arch, revision) ON DELETE CASCADE,
    FOREIGN KEY (repository_id, arch, generation)
        REFERENCES scc_generation (repository_id, arch, id) ON DELETE CASCADE
);

CREATE TABLE scc_member (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    generation bigint NOT NULL,
    member text COLLATE "C" NOT NULL CHECK (member <> ''),
    run_id bigint NOT NULL,
    PRIMARY KEY (repository_id, arch, generation, member),
    FOREIGN KEY (repository_id, arch, generation)
        REFERENCES scc_generation (repository_id, arch, id) ON DELETE CASCADE,
    FOREIGN KEY (repository_id, arch, generation, run_id)
        REFERENCES scc_run (repository_id, arch, generation, id) ON DELETE CASCADE
);

CREATE INDEX scc_member_run_idx ON scc_member (run_id);
CREATE INDEX scc_member_target_name_idx ON scc_member (repository_id, arch, member);

CREATE TABLE scc_job_input (
    job_id bigint PRIMARY KEY CHECK (job_id > 0),
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    arch text COLLATE "C" NOT NULL REFERENCES architectures (name),
    member text COLLATE "C" NOT NULL,
    actual_ref jsonb NOT NULL
);

CREATE INDEX scc_job_input_target_idx ON scc_job_input (repository_id, arch);

CREATE TABLE scc_slot (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    generation bigint NOT NULL,
    member text COLLATE "C" NOT NULL CHECK (member <> ''),
    wave smallint NOT NULL CHECK (wave BETWEEN 1 AND 16),
    job_id bigint NOT NULL UNIQUE REFERENCES scc_job_input (job_id),
    input_view bigint,
    outcome text CHECK (outcome IN ('succeeded', 'failed')),
    PRIMARY KEY (repository_id, arch, generation, member, wave),
    FOREIGN KEY (repository_id, arch, generation)
        REFERENCES scc_generation (repository_id, arch, id) ON DELETE CASCADE,
    FOREIGN KEY (repository_id, arch, input_view)
        REFERENCES repo_view (repository_id, arch, revision)
);

-- Job deletion after ordinary retention never refunds a logical slot.
CREATE INDEX scc_slot_input_view_idx ON scc_slot (repository_id, arch, input_view)
    WHERE input_view IS NOT NULL;

CREATE TABLE scc_suppression (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    generation bigint NOT NULL,
    member text COLLATE "C" NOT NULL,
    baseline_job_id bigint NOT NULL REFERENCES scc_job_input (job_id),
    comparison_key text COLLATE "C" NOT NULL CHECK (comparison_key <> ''),
    differences_ref jsonb NOT NULL,
    PRIMARY KEY (repository_id, arch, generation, member, baseline_job_id, comparison_key),
    FOREIGN KEY (repository_id, arch, generation)
        REFERENCES scc_generation (repository_id, arch, id) ON DELETE CASCADE
);

CREATE INDEX scc_suppression_job_idx ON scc_suppression (baseline_job_id);

CREATE TABLE scc_late_completion (
    job_id bigint NOT NULL,
    attempt integer NOT NULL,
    -- 0 denotes a cancelled or exhausted job without an importable worker result.
    lease_id bigint NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, attempt, lease_id)
);

CREATE FUNCTION check_scc_run_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state <> OLD.state AND (OLD.state <> 'running' OR NEW.state = 'running')
    THEN
        RAISE check_violation USING CONSTRAINT = 'scc_run_transition',
            MESSAGE = 'invalid SCC run transition';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER scc_run_transition BEFORE UPDATE OF state ON scc_run
    FOR EACH ROW EXECUTE FUNCTION check_scc_run_transition();
