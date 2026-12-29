SET LOCAL lock_timeout = '5s';

ALTER TABLE flags
    DROP CONSTRAINT flags_kind_check,
    ADD CONSTRAINT flags_kind_check CHECK (
        kind IN ('build', 'publish', 'debuginfo', 'useforbuild', 'check',
                 'binarydownload', 'sourceaccess', 'access', 'lock')
    );

CREATE TABLE yocto_package_check_rules (
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    package_name text COLLATE "C" NOT NULL CHECK (package_name <> '' AND strpos(package_name, ':') = 0),
    repository text COLLATE "C",
    arch text COLLATE "C",
    state text COLLATE "C" NOT NULL CHECK (state IN ('enable', 'disable')),
    position integer NOT NULL CHECK (position >= 0),
    CONSTRAINT yocto_package_check_rules_scope_key
        UNIQUE NULLS NOT DISTINCT (project_id, package_name, repository, arch),
    CONSTRAINT yocto_package_check_rules_arch_fk FOREIGN KEY (arch) REFERENCES architectures (name)
);
