SET LOCAL lock_timeout = '5s';

CREATE TABLE repositories (
    id bigint GENERATED ALWAYS AS IDENTITY,
    project_id bigint NOT NULL,
    name text COLLATE "C" NOT NULL,
    rebuild text COLLATE "C",
    block text COLLATE "C",
    linkedbuild text COLLATE "C",
    CONSTRAINT repositories_pkey PRIMARY KEY (id),
    CONSTRAINT repositories_project_fk FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    CONSTRAINT repositories_project_name_key UNIQUE (project_id, name),
    CONSTRAINT repositories_rebuild_check CHECK (rebuild IN ('transitive', 'direct', 'local')),
    CONSTRAINT repositories_block_check CHECK (block IN ('all', 'local', 'never')),
    CONSTRAINT repositories_linkedbuild_check CHECK (linkedbuild IN ('off', 'localdep', 'alldirect', 'alldirect_or_localdep', 'all'))
);

CREATE TABLE repository_paths (
    repository_id bigint NOT NULL,
    kind text COLLATE "C" NOT NULL,
    position integer NOT NULL,
    target_repository_id bigint NOT NULL,
    CONSTRAINT repository_paths_pkey PRIMARY KEY (repository_id, kind, position),
    CONSTRAINT repository_paths_target_key UNIQUE (repository_id, kind, target_repository_id),
    CONSTRAINT repository_paths_repository_fk FOREIGN KEY (repository_id) REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT repository_paths_target_fk FOREIGN KEY (target_repository_id) REFERENCES repositories (id) ON DELETE RESTRICT,
    CONSTRAINT repository_paths_kind_check CHECK (kind IN ('path', 'hostsystem')),
    CONSTRAINT repository_paths_position_check CHECK (position >= 0)
);

CREATE INDEX repository_paths_target_idx ON repository_paths (target_repository_id);

CREATE TABLE repository_architectures (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    position integer NOT NULL,
    CONSTRAINT repository_architectures_pkey PRIMARY KEY (repository_id, arch),
    CONSTRAINT repository_architectures_position_key UNIQUE (repository_id, position),
    CONSTRAINT repository_architectures_repository_fk FOREIGN KEY (repository_id) REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT repository_architectures_arch_fk FOREIGN KEY (arch) REFERENCES architectures (name),
    CONSTRAINT repository_architectures_position_check CHECK (position >= 0)
);

CREATE TABLE flags (
    project_id bigint NOT NULL,
    package_id bigint,
    kind text COLLATE "C" NOT NULL,
    state text COLLATE "C" NOT NULL,
    repository text COLLATE "C",
    arch text COLLATE "C",
    position integer NOT NULL,
    CONSTRAINT flags_project_fk FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    CONSTRAINT flags_package_fk FOREIGN KEY (package_id, project_id) REFERENCES packages (id, project_id) ON DELETE CASCADE,
    CONSTRAINT flags_arch_fk FOREIGN KEY (arch) REFERENCES architectures (name),
    CONSTRAINT flags_scope_key UNIQUE NULLS NOT DISTINCT (project_id, package_id, kind, repository, arch),
    CONSTRAINT flags_kind_check CHECK (kind IN ('build', 'publish', 'debuginfo', 'useforbuild', 'binarydownload', 'sourceaccess', 'access', 'lock')),
    CONSTRAINT flags_state_check CHECK (state IN ('enable', 'disable')),
    CONSTRAINT flags_position_check CHECK (position >= 0)
);

CREATE TABLE role_assignments (
    project_id bigint NOT NULL,
    package_id bigint,
    user_id bigint,
    group_id bigint,
    role text COLLATE "C" NOT NULL,
    CONSTRAINT role_assignments_project_fk FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    CONSTRAINT role_assignments_package_fk FOREIGN KEY (package_id, project_id) REFERENCES packages (id, project_id) ON DELETE CASCADE,
    CONSTRAINT role_assignments_user_fk FOREIGN KEY (user_id) REFERENCES users (id),
    CONSTRAINT role_assignments_group_fk FOREIGN KEY (group_id) REFERENCES groups (id),
    CONSTRAINT role_assignments_principal_check CHECK (num_nonnulls(user_id, group_id) = 1),
    CONSTRAINT role_assignments_role_check CHECK (role IN ('maintainer', 'bugowner', 'reviewer', 'downloader', 'reader')),
    CONSTRAINT role_assignments_principal_key UNIQUE NULLS NOT DISTINCT (project_id, package_id, role, user_id, group_id)
);

CREATE INDEX role_assignments_user_idx ON role_assignments (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX role_assignments_group_idx ON role_assignments (group_id) WHERE group_id IS NOT NULL;
