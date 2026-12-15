SET LOCAL lock_timeout = '5s';

CREATE TABLE project_service_revisions (
    project_id bigint NOT NULL
        CONSTRAINT project_service_revisions_project_fk REFERENCES projects (id),
    rev bigint NOT NULL CONSTRAINT project_service_revisions_rev_ck CHECK (rev > 0),
    -- NULL records deletion; prior definitions remain addressable by revision.
    content bytea,
    sha256 text COLLATE "C" GENERATED ALWAYS AS (encode(sha256(content), 'hex')) STORED,
    time timestamptz NOT NULL DEFAULT date_trunc('second', now())
        CONSTRAINT project_service_revisions_time_ck CHECK (time = date_trunc('second', time)),
    user_login text COLLATE "C" NOT NULL,
    CONSTRAINT project_service_revisions_pk PRIMARY KEY (project_id, rev)
);
