SET LOCAL lock_timeout = '5s';

ALTER TABLE scm_sources
    ADD COLUMN stale boolean NOT NULL DEFAULT true,
    DROP CONSTRAINT scm_sources_error_code_check,
    ADD CONSTRAINT scm_sources_error_code_check CHECK (
        last_error_code IS NULL OR last_error_code IN (
            'fetch_rejected', 'fetch_failed', 'storage', 'invalid_result', 'lock', 'lease_expired',
            'submodule_unsupported', 'lfs_unsupported', 'unsafe_path', 'limit_exceeded',
            'missing_layout', 'project_locked', 'ssh_unsupported', 'access_denied', 'ref_not_found',
            'package_locked'
        )
    ) NOT VALID;

DROP INDEX scm_sources_due_idx;
CREATE INDEX scm_sources_due_idx ON scm_sources (checked_at, id)
    WHERE state IN ('idle', 'failed') AND (NOT fixed_ref OR stale);

CREATE TABLE scm_sync_issues (
    source_id bigint NOT NULL REFERENCES scm_sources (id) ON DELETE CASCADE,
    package_name text COLLATE "C" NOT NULL,
    code text NOT NULL,
    detail text NOT NULL,
    PRIMARY KEY (source_id, package_name, code)
);

ALTER TABLE scm_sync_issues
    ADD CONSTRAINT scm_sync_issues_package_name_check CHECK (
        octet_length(package_name) BETWEEN 1 AND 255
        AND package_name !~ U&'[\0001-\001F\007F-\009F]'
    ) NOT VALID,
    ADD CONSTRAINT scm_sync_issues_code_check CHECK (
        code IN (
            'invalid_name', 'invalid_meta', 'invalid_link', 'invalid_config', 'too_large',
            'package_locked', 'storage'
        )
    ) NOT VALID,
    ADD CONSTRAINT scm_sync_issues_detail_check CHECK (octet_length(detail) <= 256) NOT VALID;

UPDATE scm_sources SET stale = false WHERE current_commit IS NOT NULL;
