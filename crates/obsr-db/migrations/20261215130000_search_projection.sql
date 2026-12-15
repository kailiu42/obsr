SET LOCAL lock_timeout = '5s';

-- A batch row is a complete, immutable image, including when it has no entries.
CREATE TABLE source_search_batches (
    package_id bigint NOT NULL,
    revision_id bigint NOT NULL,
    PRIMARY KEY (package_id, revision_id),
    FOREIGN KEY (package_id, revision_id)
        REFERENCES source_revisions (package_id, id) ON DELETE CASCADE
);

CREATE TABLE source_search_issues (
    package_id bigint NOT NULL,
    revision_id bigint NOT NULL,
    tracker text COLLATE "C" NOT NULL CHECK (tracker <> ''),
    name text COLLATE "C" NOT NULL CHECK (name <> ''),
    PRIMARY KEY (package_id, revision_id, tracker, name),
    FOREIGN KEY (package_id, revision_id)
        REFERENCES source_search_batches (package_id, revision_id) ON DELETE CASCADE
);

CREATE INDEX source_search_issues_lookup
    ON source_search_issues (tracker, name, package_id, revision_id);

CREATE TABLE source_search_channels (
    package_id bigint NOT NULL,
    revision_id bigint NOT NULL,
    name text COLLATE "C" NOT NULL CHECK (name <> ''),
    PRIMARY KEY (package_id, revision_id, name),
    FOREIGN KEY (package_id, revision_id)
        REFERENCES source_search_batches (package_id, revision_id) ON DELETE CASCADE
);

CREATE INDEX source_search_channels_lookup
    ON source_search_channels (name, package_id, revision_id);

CREATE TABLE source_search_channel_binaries (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    package_id bigint NOT NULL,
    revision_id bigint NOT NULL,
    channel_name text COLLATE "C" NOT NULL,
    name text COLLATE "C" NOT NULL CHECK (name <> ''),
    arch text COLLATE "C" CHECK (arch <> ''),
    -- Keep the identities in the immutable snapshot when a target disappears.
    -- The reader must re-resolve non-null targets and exclude inaccessible ones.
    destination_package_id bigint CHECK (destination_package_id > 0),
    destination_repository_id bigint CHECK (destination_repository_id > 0),
    UNIQUE NULLS NOT DISTINCT (
        package_id, revision_id, channel_name, name, arch,
        destination_package_id, destination_repository_id
    ),
    FOREIGN KEY (package_id, revision_id, channel_name)
        REFERENCES source_search_channels (package_id, revision_id, name) ON DELETE CASCADE
);

CREATE INDEX source_search_channel_binaries_lookup
    ON source_search_channel_binaries (name, package_id, revision_id);

CREATE TABLE published_search_batches (
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    snapshot text COLLATE "C" NOT NULL CHECK (snapshot ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$'),
    PRIMARY KEY (repository_id, snapshot)
);

CREATE TABLE published_search_entries (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL,
    snapshot text COLLATE "C" NOT NULL,
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('binary', 'repoinfo', 'pattern')),
    arch text COLLATE "C" CHECK (arch <> ''),
    filename text COLLATE "C" NOT NULL CHECK (filename <> ''),
    name text COLLATE "C" NOT NULL CHECK (name <> ''),
    version text COLLATE "C" CHECK (version <> ''),
    versrel text COLLATE "C" CHECK (versrel <> ''),
    version_sort_key bytea CHECK (octet_length(version_sort_key) > 0),
    -- These are sealed facts, not references that should prevent live catalog deletion.
    package_id bigint CHECK (package_id > 0),
    path_repository_id bigint CHECK (path_repository_id > 0),
    FOREIGN KEY (repository_id, snapshot)
        REFERENCES published_search_batches (repository_id, snapshot) ON DELETE CASCADE,
    UNIQUE NULLS NOT DISTINCT (repository_id, snapshot, kind, arch, filename, name),
    CHECK (
        (kind = 'binary' AND arch IS NOT NULL AND
            num_nonnulls(version, versrel, version_sort_key, package_id) = 4)
        OR
        (kind <> 'binary' AND num_nonnulls(version, versrel, version_sort_key, package_id) = 0)
    )
);

-- Binaries are files; metadata files can describe several distinct named entries.
CREATE UNIQUE INDEX published_search_binary_file_key
    ON published_search_entries (repository_id, snapshot, arch, filename) WHERE kind = 'binary';
CREATE INDEX published_search_entries_lookup
    ON published_search_entries (kind, name, version_sort_key DESC, id);
CREATE INDEX published_search_entries_package
    ON published_search_entries (package_id, repository_id, snapshot) WHERE kind = 'binary';

-- These views establish version authority only. The search layer rechecks visibility.
CREATE VIEW current_source_search_batches AS
    SELECT b.*
    FROM source_search_batches AS b
    JOIN packages AS k ON k.id = b.package_id AND k.deleted_at IS NULL
    JOIN projects AS p ON p.id = k.project_id AND p.deleted_at IS NULL
    WHERE b.revision_id = (
        SELECT r.id FROM source_revisions AS r
        WHERE r.package_id = b.package_id ORDER BY r.rev DESC LIMIT 1
    );

CREATE VIEW current_source_search_issues AS
    SELECT e.*
    FROM source_search_issues AS e
    JOIN current_source_search_batches AS b USING (package_id, revision_id);

CREATE VIEW current_source_search_channels AS
    SELECT e.*
    FROM source_search_channels AS e
    JOIN current_source_search_batches AS b USING (package_id, revision_id);

CREATE VIEW current_source_search_channel_binaries AS
    SELECT e.*
    FROM source_search_channel_binaries AS e
    JOIN current_source_search_batches AS b USING (package_id, revision_id);

CREATE VIEW current_published_search_entries AS
    SELECT e.*
    FROM published_search_entries AS e
    JOIN published_repos AS p
      ON p.repository_id = e.repository_id AND p.current_snapshot = e.snapshot;
