SET LOCAL lock_timeout = '5s';

CREATE TABLE published_repos (
    repository_id bigint NOT NULL,
    current_snapshot text COLLATE "C",
    generation bigint NOT NULL,
    state text COLLATE "C" NOT NULL,
    last_error text,
    published_at timestamptz,
    inputs jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT published_repos_pkey PRIMARY KEY (repository_id),
    CONSTRAINT published_repos_repository_fkey FOREIGN KEY (repository_id) REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT published_repos_snapshot_check CHECK (current_snapshot ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$'),
    CONSTRAINT published_repos_generation_check CHECK (generation > 0),
    CONSTRAINT published_repos_state_check CHECK (state IN ('publishing', 'published', 'failed', 'unpublished')),
    CONSTRAINT published_repos_error_check CHECK ((last_error IS NOT NULL) = (state = 'failed')),
    CONSTRAINT published_repos_inputs_check CHECK (jsonb_typeof(inputs) = 'object'),
    CONSTRAINT published_repos_pointer_check CHECK (
        (current_snapshot IS NOT NULL) = (published_at IS NOT NULL)
        AND (current_snapshot IS NOT NULL OR inputs = '{}'::jsonb)
        AND (state <> 'published' OR current_snapshot IS NOT NULL)
        AND (state <> 'unpublished' OR current_snapshot IS NULL)
    )
);
