SET LOCAL lock_timeout = '5s';

CREATE TABLE meta_revisions (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT meta_revisions_pk PRIMARY KEY,
    project_id bigint NOT NULL CONSTRAINT meta_revisions_project_fk REFERENCES projects (id),
    package_id bigint,
    rev bigint NOT NULL CONSTRAINT meta_revisions_rev_ck CHECK (rev > 0),
    srcmd5 text COLLATE "C" NOT NULL
        CONSTRAINT meta_revisions_srcmd5_ck CHECK (srcmd5 ~ '^[0-9a-f]{32}$'),
    time timestamptz NOT NULL DEFAULT date_trunc('second', now())
        CONSTRAINT meta_revisions_time_ck CHECK (time = date_trunc('second', time)),
    user_login text COLLATE "C" NOT NULL,
    comment text,
    requestid bigint CONSTRAINT meta_revisions_requestid_ck CHECK (requestid >= 0),
    CONSTRAINT meta_revisions_package_fk FOREIGN KEY (package_id, project_id)
        REFERENCES packages (id, project_id)
);

CREATE UNIQUE INDEX meta_revisions_project_rev_key
    ON meta_revisions (project_id, rev) WHERE package_id IS NULL;
CREATE UNIQUE INDEX meta_revisions_package_rev_key
    ON meta_revisions (package_id, rev) WHERE package_id IS NOT NULL;
CREATE INDEX meta_revisions_project_srcmd5_idx
    ON meta_revisions (project_id, srcmd5, rev DESC) WHERE package_id IS NULL;
CREATE INDEX meta_revisions_package_srcmd5_idx
    ON meta_revisions (package_id, srcmd5, rev DESC) WHERE package_id IS NOT NULL;

CREATE TABLE meta_revision_files (
    meta_revision_id bigint NOT NULL
        CONSTRAINT meta_revision_files_revision_fk REFERENCES meta_revisions (id),
    name text COLLATE "C" NOT NULL CONSTRAINT meta_revision_files_name_ck CHECK (name = '_meta'),
    content bytea NOT NULL,
    md5 text COLLATE "C" GENERATED ALWAYS AS (md5(content)) STORED NOT NULL,
    size bigint GENERATED ALWAYS AS (octet_length(content)) STORED NOT NULL,
    mtime timestamptz NOT NULL
        CONSTRAINT meta_revision_files_mtime_ck CHECK (mtime = date_trunc('second', mtime)),
    CONSTRAINT meta_revision_files_pk PRIMARY KEY (meta_revision_id, name)
);
