SET LOCAL lock_timeout = '5s';

ALTER TABLE build_jobs
    ADD COLUMN meta text,
    ADD COLUMN meta_md5 text COLLATE "C",
    ADD CONSTRAINT build_jobs_meta_check CHECK (
        (meta IS NULL) = (meta_md5 IS NULL) AND meta_md5 ~ '^[0-9a-f]{32}$'
    ) NOT VALID;
