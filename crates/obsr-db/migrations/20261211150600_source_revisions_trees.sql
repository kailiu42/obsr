SET LOCAL lock_timeout = '5s';

CREATE TABLE source_blobs (
    package_id bigint NOT NULL CONSTRAINT source_blobs_package_fk REFERENCES packages (id),
    md5 text COLLATE "C" NOT NULL CONSTRAINT source_blobs_md5_ck CHECK (md5 ~ '^[0-9a-f]{32}$'),
    sha256 text COLLATE "C" NOT NULL
        CONSTRAINT source_blobs_sha256_ck CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CONSTRAINT source_blobs_size_ck CHECK (size >= 0),
    CONSTRAINT source_blobs_pk PRIMARY KEY (package_id, md5),
    -- Include size so tree entries cannot disagree with their blob's length.
    CONSTRAINT source_blobs_metadata_key UNIQUE (package_id, md5, sha256, size)
);

CREATE TABLE source_trees (
    package_id bigint NOT NULL CONSTRAINT source_trees_package_fk REFERENCES packages (id),
    srcmd5 text COLLATE "C" NOT NULL
        CONSTRAINT source_trees_srcmd5_ck CHECK (srcmd5 ~ '^[0-9a-f]{32}([0-9a-f]{8})?$'),
    CONSTRAINT source_trees_pk PRIMARY KEY (package_id, srcmd5)
);

CREATE TABLE source_tree_entries (
    package_id bigint NOT NULL,
    srcmd5 text COLLATE "C" NOT NULL,
    name text COLLATE "C" NOT NULL,
    md5 text COLLATE "C" NOT NULL
        CONSTRAINT source_tree_entries_md5_ck CHECK (md5 ~ '^[0-9a-f]{32}$'),
    sha256 text COLLATE "C",
    size bigint,
    CONSTRAINT source_tree_entries_pk PRIMARY KEY (package_id, srcmd5, name),
    CONSTRAINT source_tree_entries_tree_fk FOREIGN KEY (package_id, srcmd5)
        REFERENCES source_trees (package_id, srcmd5),
    CONSTRAINT source_tree_entries_blob_fk FOREIGN KEY (package_id, md5, sha256, size)
        REFERENCES source_blobs (package_id, md5, sha256, size),
    CONSTRAINT source_tree_entries_kind_ck CHECK (
        (name IN ('/LINK', '/SERVICE', '/LSERVICE', '/LXSERVICE') AND sha256 IS NULL AND size IS NULL)
        OR (name <> '' AND name NOT LIKE '%/%' AND sha256 IS NOT NULL AND size IS NOT NULL)
    )
);

CREATE TABLE source_revisions (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT source_revisions_pk PRIMARY KEY,
    package_id bigint NOT NULL,
    rev bigint NOT NULL CONSTRAINT source_revisions_rev_ck CHECK (rev > 0),
    vrev text COLLATE "C",
    srcmd5 text COLLATE "C" NOT NULL,
    version text COLLATE "C",
    time timestamptz NOT NULL DEFAULT date_trunc('second', now())
        CONSTRAINT source_revisions_time_ck CHECK (time = date_trunc('second', time)),
    user_login text COLLATE "C" NOT NULL,
    comment text,
    requestid bigint CONSTRAINT source_revisions_requestid_ck CHECK (requestid >= 0),
    CONSTRAINT source_revisions_package_rev_key UNIQUE (package_id, rev),
    CONSTRAINT source_revisions_tree_fk FOREIGN KEY (package_id, srcmd5)
        REFERENCES source_trees (package_id, srcmd5)
);

CREATE INDEX source_revisions_version_idx ON source_revisions (package_id, version, rev DESC);
CREATE INDEX source_revisions_srcmd5_idx ON source_revisions (package_id, srcmd5, rev DESC);

CREATE TABLE source_uploads (
    package_id bigint CONSTRAINT source_uploads_pk PRIMARY KEY,
    srcmd5 text COLLATE "C" NOT NULL,
    CONSTRAINT source_uploads_tree_fk FOREIGN KEY (package_id, srcmd5)
        REFERENCES source_trees (package_id, srcmd5)
);

CREATE TABLE project_config_revisions (
    project_id bigint NOT NULL
        CONSTRAINT project_config_revisions_project_fk REFERENCES projects (id),
    rev bigint NOT NULL CONSTRAINT project_config_revisions_rev_ck CHECK (rev > 0),
    content text NOT NULL,
    md5 text COLLATE "C" NOT NULL
        CONSTRAINT project_config_revisions_md5_ck CHECK (md5 ~ '^[0-9a-f]{32}$'),
    time timestamptz NOT NULL DEFAULT date_trunc('second', now())
        CONSTRAINT project_config_revisions_time_ck CHECK (time = date_trunc('second', time)),
    user_login text COLLATE "C" NOT NULL,
    comment text,
    requestid bigint CONSTRAINT project_config_revisions_requestid_ck CHECK (requestid >= 0),
    CONSTRAINT project_config_revisions_pk PRIMARY KEY (project_id, rev)
);
