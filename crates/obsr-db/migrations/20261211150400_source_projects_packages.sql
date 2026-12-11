SET LOCAL lock_timeout = '5s';

CREATE TABLE projects (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT projects_pk PRIMARY KEY,
    name text COLLATE "C" NOT NULL,
    kind text NOT NULL DEFAULT 'standard'
        CONSTRAINT projects_kind_ck CHECK (kind IN
            ('standard', 'maintenance', 'maintenance_incident', 'maintenance_release')),
    title text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '',
    url text,
    devel_project_id bigint CONSTRAINT projects_devel_fk REFERENCES projects (id),
    src_shard_id bigint NOT NULL,
    repo_shard_id bigint NOT NULL,
    src_shard_kind text NOT NULL DEFAULT 'src'
        CONSTRAINT projects_src_shard_kind_ck CHECK (src_shard_kind = 'src'),
    repo_shard_kind text NOT NULL DEFAULT 'repo'
        CONSTRAINT projects_repo_shard_kind_ck CHECK (repo_shard_kind = 'repo'),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz,
    CONSTRAINT projects_src_shard_fk FOREIGN KEY (src_shard_id, src_shard_kind)
        REFERENCES storage_shards (id, kind),
    CONSTRAINT projects_repo_shard_fk FOREIGN KEY (repo_shard_id, repo_shard_kind)
        REFERENCES storage_shards (id, kind)
);

CREATE UNIQUE INDEX projects_live_name_key ON projects (name) WHERE deleted_at IS NULL;

CREATE TABLE packages (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT packages_pk PRIMARY KEY,
    project_id bigint NOT NULL CONSTRAINT packages_project_fk REFERENCES projects (id),
    name text COLLATE "C" NOT NULL CONSTRAINT packages_name_ck CHECK (name <> '_project'),
    title text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '',
    url text,
    releasename text COLLATE "C",
    bcntsynctag text COLLATE "C",
    devel_package_id bigint CONSTRAINT packages_devel_fk REFERENCES packages (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz,
    -- Independently deleted packages can share the same now() in one transaction.
    deleted_with_project boolean NOT NULL DEFAULT false,
    CONSTRAINT packages_deleted_with_project_ck CHECK (NOT deleted_with_project OR deleted_at IS NOT NULL),
    CONSTRAINT packages_id_project_key UNIQUE (id, project_id)
);

CREATE UNIQUE INDEX packages_live_name_key ON packages (project_id, name) WHERE deleted_at IS NULL;
CREATE INDEX packages_project_id_idx ON packages (project_id, id);

CREATE TABLE project_links (
    project_id bigint NOT NULL CONSTRAINT project_links_project_fk REFERENCES projects (id),
    position integer NOT NULL CONSTRAINT project_links_position_ck CHECK (position >= 0),
    linked_project_id bigint NOT NULL CONSTRAINT project_links_target_fk REFERENCES projects (id),
    vrevmode text NOT NULL DEFAULT 'standard'
        CONSTRAINT project_links_vrevmode_ck CHECK (vrevmode IN ('standard', 'unextend', 'extend')),
    CONSTRAINT project_links_pk PRIMARY KEY (project_id, position),
    CONSTRAINT project_links_target_key UNIQUE (project_id, linked_project_id)
);

CREATE FUNCTION check_project_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.name IS DISTINCT FROM OLD.name OR (
        (NEW.src_shard_id, NEW.repo_shard_id) IS DISTINCT FROM
        (OLD.src_shard_id, OLD.repo_shard_id) AND
        current_setting('obsr.allow_shard_move', true) IS DISTINCT FROM 'on'
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'projects_immutable', MESSAGE = 'project name and shards are immutable';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER projects_immutable BEFORE UPDATE ON projects
    FOR EACH ROW EXECUTE FUNCTION check_project_immutable();

CREATE FUNCTION check_package_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.name, NEW.project_id) IS DISTINCT FROM (OLD.name, OLD.project_id) THEN
        RAISE check_violation USING CONSTRAINT = 'packages_immutable', MESSAGE = 'package name and project are immutable';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER packages_immutable BEFORE UPDATE ON packages
    FOR EACH ROW EXECUTE FUNCTION check_package_immutable();
