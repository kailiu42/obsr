SET LOCAL lock_timeout = '5s';

CREATE TABLE yocto_rebuild_requests (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    unit text COLLATE "C" NOT NULL CHECK (unit <> ''),
    -- A wave must not consume a request newer than the plan it dispatches.
    generation bigint NOT NULL CHECK (generation > 0),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (repository_id, arch, unit),
    FOREIGN KEY (repository_id, arch) REFERENCES yocto_targets (repository_id, arch) ON DELETE CASCADE
);
