SET LOCAL lock_timeout = '5s';

CREATE TABLE yocto_layer_snapshots (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id bigint NOT NULL REFERENCES projects (id),
    commit_sha text COLLATE "C" NOT NULL
        CHECK (commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
    -- The empty string is the repository root and participates in uniqueness.
    subdir text COLLATE "C" NOT NULL,
    manifest_sha256 text COLLATE "C" NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    commit_time timestamptz,
    commit_author text,
    commit_subject text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, commit_sha, subdir),
    UNIQUE (project_id, id)
);

CREATE TABLE yocto_layer_entries (
    snapshot_id bigint NOT NULL REFERENCES yocto_layer_snapshots (id),
    path text COLLATE "C" NOT NULL CHECK (path <> ''),
    package_name text COLLATE "C" NOT NULL CHECK (package_name NOT IN ('', '_project')),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('recipe', 'append')),
    version text CHECK (version <> ''),
    PRIMARY KEY (snapshot_id, path)
);

CREATE INDEX yocto_layer_entries_package_idx ON yocto_layer_entries (snapshot_id, package_name);

CREATE TABLE yocto_projects (
    project_id bigint PRIMARY KEY REFERENCES projects (id),
    role text COLLATE "C" NOT NULL CHECK (role IN ('layer', 'bitbake', 'composition')),
    domain_id bigint REFERENCES yocto_domains (id),
    current_snapshot_id bigint,
    FOREIGN KEY (project_id, current_snapshot_id)
        REFERENCES yocto_layer_snapshots (project_id, id),
    CHECK (role <> 'composition' OR current_snapshot_id IS NULL)
);

CREATE INDEX yocto_projects_domain_idx ON yocto_projects (domain_id);

CREATE TABLE yocto_config_revisions (
    project_id bigint NOT NULL REFERENCES yocto_projects (project_id),
    rev bigint NOT NULL CHECK (rev > 0),
    content text NOT NULL,
    sha256 text COLLATE "C" NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    time timestamptz NOT NULL DEFAULT date_trunc('second', now())
        CHECK (time = date_trunc('second', time)),
    user_login text COLLATE "C" NOT NULL,
    comment text,
    PRIMARY KEY (project_id, rev)
);

CREATE FUNCTION reject_yocto_source_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE check_violation USING MESSAGE = 'Yocto source history is immutable';
END
$$;

CREATE TRIGGER yocto_layer_snapshots_immutable BEFORE UPDATE ON yocto_layer_snapshots
    FOR EACH ROW EXECUTE FUNCTION reject_yocto_source_update();
CREATE TRIGGER yocto_layer_entries_immutable BEFORE UPDATE ON yocto_layer_entries
    FOR EACH ROW EXECUTE FUNCTION reject_yocto_source_update();
CREATE TRIGGER yocto_config_revisions_immutable BEFORE UPDATE ON yocto_config_revisions
    FOR EACH ROW EXECUTE FUNCTION reject_yocto_source_update();
CREATE TRIGGER yocto_projects_role_immutable BEFORE UPDATE ON yocto_projects
    FOR EACH ROW
    WHEN ((NEW.project_id, NEW.role) IS DISTINCT FROM (OLD.project_id, OLD.role))
    EXECUTE FUNCTION reject_yocto_source_update();
