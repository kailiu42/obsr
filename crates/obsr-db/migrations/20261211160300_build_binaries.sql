SET LOCAL lock_timeout = '5s';

CREATE TABLE binaries (
    id bigint GENERATED ALWAYS AS IDENTITY,
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    package_name text COLLATE "C" NOT NULL,
    filename text COLLATE "C" NOT NULL,
    kind text COLLATE "C" NOT NULL,
    name text COLLATE "C",
    epoch bigint,
    version text,
    release text,
    binary_arch text COLLATE "C",
    hdrmd5 text COLLATE "C",
    sha256 text COLLATE "C" NOT NULL,
    size bigint NOT NULL,
    mtime timestamptz NOT NULL,
    deps jsonb,
    job_id bigint NOT NULL,
    job_attempt integer NOT NULL,
    CONSTRAINT binaries_pkey PRIMARY KEY (id),
    CONSTRAINT binaries_target_filename_key UNIQUE (repository_id, arch, package_name, filename),
    CONSTRAINT binaries_id_target_key UNIQUE (id, repository_id, arch),
    CONSTRAINT binaries_repository_fkey FOREIGN KEY (repository_id) REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT binaries_arch_fkey FOREIGN KEY (arch) REFERENCES architectures (name),
    CONSTRAINT binaries_filename_check CHECK (
        octet_length(filename) BETWEEN 1 AND 255 AND left(filename, 1) <> '.'
        AND strpos(filename, '/') = 0 AND strpos(filename, chr(92)) = 0
        AND filename !~ '[[:cntrl:]]'
    ),
    CONSTRAINT binaries_kind_check CHECK (
        (kind = 'package' AND num_nonnulls(name, epoch, version, release, binary_arch, hdrmd5, deps) = 7)
        OR (kind = 'other' AND num_nonnulls(name, epoch, version, release, binary_arch, hdrmd5, deps) = 0)
    ),
    CONSTRAINT binaries_name_check CHECK (name <> ''),
    CONSTRAINT binaries_epoch_check CHECK (epoch BETWEEN 0 AND 4294967295),
    CONSTRAINT binaries_hdrmd5_check CHECK (hdrmd5 ~ '^[0-9a-f]{32}$'),
    CONSTRAINT binaries_sha256_check CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT binaries_size_check CHECK (size >= 0),
    CONSTRAINT binaries_deps_check CHECK (jsonb_typeof(deps) = 'object'),
    CONSTRAINT binaries_origin_check CHECK (job_id > 0 AND job_attempt > 0)
);

CREATE TABLE binary_full_entries (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    name text COLLATE "C" NOT NULL,
    binary_id bigint NOT NULL,
    CONSTRAINT binary_full_entries_pkey PRIMARY KEY (repository_id, arch, name),
    CONSTRAINT binary_full_entries_binary_fkey FOREIGN KEY (binary_id, repository_id, arch)
        REFERENCES binaries (id, repository_id, arch) ON DELETE CASCADE,
    CONSTRAINT binary_full_entries_name_check CHECK (
        octet_length(name) BETWEEN 1 AND 255 AND left(name, 1) <> '.'
        AND strpos(name, '/') = 0 AND strpos(name, chr(92)) = 0
        AND name !~ '[[:cntrl:]]'
    )
);

CREATE INDEX binary_full_entries_binary_idx ON binary_full_entries (binary_id, repository_id, arch);

CREATE TABLE prpa_full_state (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    generation bigint NOT NULL,
    CONSTRAINT prpa_full_state_pkey PRIMARY KEY (repository_id, arch),
    CONSTRAINT prpa_full_state_repository_fkey FOREIGN KEY (repository_id) REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT prpa_full_state_arch_fkey FOREIGN KEY (arch) REFERENCES architectures (name),
    CONSTRAINT prpa_full_state_generation_check CHECK (generation > 0)
);
