SET LOCAL lock_timeout = '5s';

ALTER TABLE scm_sources
    DROP CONSTRAINT scm_sources_shape_check,
    ADD CONSTRAINT scm_sources_shape_check CHECK (
        (state = 'pending') = (run_at IS NOT NULL)
        AND (state = 'running') = (lease_owner IS NOT NULL)
        AND (state = 'running') = (lease_expires_at IS NOT NULL)
        AND (NOT rerun OR state = 'running')
        AND (NOT fixed_ref OR git_ref IS NOT NULL)
        AND failures >= 0 AND attempt >= 0
        AND (state <> 'running' OR attempt > 0)
        AND (state NOT IN ('idle', 'failed') OR checked_at IS NOT NULL)
        AND (state <> 'failed' OR last_error_code IS NOT NULL)
        AND (current_commit IS NULL) = (synced_at IS NULL)
        AND (last_error_code IS NULL) = (last_error_detail IS NULL)
        AND (last_error_detail IS NULL OR octet_length(last_error_detail) <= 256)
    ) NOT VALID,
    ADD CONSTRAINT scm_sources_error_code_check CHECK (
        last_error_code IS NULL OR last_error_code IN (
            'fetch_rejected', 'fetch_failed', 'storage', 'invalid_result', 'lock', 'lease_expired',
            'submodule_unsupported', 'lfs_unsupported', 'unsafe_path', 'limit_exceeded',
            'missing_layout', 'project_locked'
        )
    ) NOT VALID;
