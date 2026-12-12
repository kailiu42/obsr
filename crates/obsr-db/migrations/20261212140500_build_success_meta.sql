SET LOCAL lock_timeout = '5s';

CREATE TABLE build_success_meta (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    package_name text COLLATE "C" NOT NULL,
    srcmd5 text COLLATE "C" NOT NULL,
    meta_md5 text COLLATE "C" NOT NULL,
    meta_size bigint NOT NULL,
    meta text,
    job_id bigint NOT NULL,
    job_attempt integer NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT build_success_meta_pkey PRIMARY KEY (repository_id, arch, package_name),
    CONSTRAINT build_success_meta_repository_fkey FOREIGN KEY (repository_id)
        REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT build_success_meta_arch_fkey FOREIGN KEY (arch) REFERENCES architectures (name),
    CONSTRAINT build_success_meta_contents_check CHECK (
        meta_size >= 0 AND (meta IS NULL) = (meta_size > 65536)
        AND (meta IS NULL OR octet_length(meta) = meta_size)
    ),
    CONSTRAINT build_success_meta_meta_md5_check CHECK (meta_md5 ~ '^[0-9a-f]{32}$'),
    CONSTRAINT build_success_meta_srcmd5_check CHECK (srcmd5 ~ '^[0-9a-f]{32}([0-9a-f]{8})?$'),
    CONSTRAINT build_success_meta_job_id_check CHECK (job_id > 0),
    CONSTRAINT build_success_meta_job_attempt_check CHECK (job_attempt > 0)
);
