SET LOCAL lock_timeout = '5s';

CREATE TABLE aggregate_inputs (
    revision_id bigint NOT NULL CONSTRAINT aggregate_inputs_revision_fk
        REFERENCES source_revisions (id) ON DELETE CASCADE,
    repository_id bigint NOT NULL CONSTRAINT aggregate_inputs_repository_fk
        REFERENCES repositories (id) ON DELETE CASCADE,
    arch text COLLATE "C" NOT NULL CONSTRAINT aggregate_inputs_arch_fk
        REFERENCES architectures (name),
    position integer NOT NULL CONSTRAINT aggregate_inputs_position_ck CHECK (position >= 0),
    source_repository_id bigint NOT NULL CONSTRAINT aggregate_inputs_source_repository_fk
        REFERENCES repositories (id) ON DELETE CASCADE,
    source_arch text COLLATE "C" NOT NULL CONSTRAINT aggregate_inputs_source_arch_fk
        REFERENCES architectures (name),
    -- NULL selects every container in the source repository, including all flavors.
    source_package text COLLATE "C" CONSTRAINT aggregate_inputs_source_package_ck
        CHECK (source_package <> ''),
    binaries text[] NOT NULL,
    no_sources boolean NOT NULL,
    no_updateinfo boolean NOT NULL,
    resign boolean,
    CONSTRAINT aggregate_inputs_pk PRIMARY KEY (revision_id, repository_id, arch, position)
);

CREATE INDEX aggregate_inputs_repository_idx ON aggregate_inputs (repository_id);
CREATE INDEX aggregate_inputs_reverse_idx
    ON aggregate_inputs (source_repository_id, source_arch, source_package);
