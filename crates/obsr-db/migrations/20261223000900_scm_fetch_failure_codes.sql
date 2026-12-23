SET LOCAL lock_timeout = '5s';

ALTER TABLE scm_sources
    DROP CONSTRAINT scm_sources_error_code_check,
    ADD CONSTRAINT scm_sources_error_code_check CHECK (
        last_error_code IS NULL OR last_error_code IN (
            'fetch_rejected', 'fetch_failed', 'storage', 'invalid_result', 'lock', 'lease_expired',
            'submodule_unsupported', 'lfs_unsupported', 'unsafe_path', 'limit_exceeded',
            'missing_layout', 'project_locked', 'ssh_unsupported', 'access_denied', 'ref_not_found'
        )
    ) NOT VALID;
