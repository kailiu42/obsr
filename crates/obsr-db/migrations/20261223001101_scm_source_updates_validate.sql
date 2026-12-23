SET LOCAL lock_timeout = '5s';

ALTER TABLE scm_sources VALIDATE CONSTRAINT scm_sources_error_code_check;

ALTER TABLE scm_sync_issues
    VALIDATE CONSTRAINT scm_sync_issues_package_name_check,
    VALIDATE CONSTRAINT scm_sync_issues_code_check,
    VALIDATE CONSTRAINT scm_sync_issues_detail_check;
