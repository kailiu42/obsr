SET LOCAL lock_timeout = '5s';

ALTER TABLE scm_sources
    VALIDATE CONSTRAINT scm_sources_shape_check,
    VALIDATE CONSTRAINT scm_sources_error_code_check;
