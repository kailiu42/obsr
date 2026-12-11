SET LOCAL lock_timeout = '5s';

CREATE TABLE prpa_state (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    epoch bigint NOT NULL,
    state text NOT NULL,
    details text,
    dirty boolean NOT NULL,
    packstatus jsonb NOT NULL,
    packstatus_digest bytea NOT NULL,
    lastcheck jsonb,
    checked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT prpa_state_pkey PRIMARY KEY (repository_id, arch),
    CONSTRAINT prpa_state_repository_fkey FOREIGN KEY (repository_id)
        REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT prpa_state_arch_fkey FOREIGN KEY (arch) REFERENCES architectures (name),
    CONSTRAINT prpa_state_epoch_check CHECK (epoch > 0),
    CONSTRAINT prpa_state_digest_check CHECK (octet_length(packstatus_digest) = 32)
);

CREATE TABLE build_meta (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    package_name text COLLATE "C" NOT NULL,
    srcmd5 text COLLATE "C" NOT NULL,
    meta_md5 text COLLATE "C" NOT NULL,
    is_fake boolean NOT NULL,
    meta_size bigint NOT NULL,
    meta text,
    job_id bigint NOT NULL,
    job_attempt integer NOT NULL,
    consecutive_failures integer NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT build_meta_pkey PRIMARY KEY (repository_id, arch, package_name),
    CONSTRAINT build_meta_repository_fkey FOREIGN KEY (repository_id)
        REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT build_meta_arch_fkey FOREIGN KEY (arch) REFERENCES architectures (name),
    CONSTRAINT build_meta_contents_check CHECK (
        meta_size >= 0 AND (meta IS NULL) = (meta_size > 65536)
        AND (meta IS NULL OR octet_length(meta) = meta_size)
    ),
    CONSTRAINT build_meta_job_id_check CHECK (job_id > 0),
    CONSTRAINT build_meta_job_attempt_check CHECK (job_attempt > 0),
    CONSTRAINT build_meta_failures_check CHECK (consecutive_failures >= 0)
);
