-- Pause old PR writers before migrating and resume writes only with the new allocator.
SET LOCAL lock_timeout = '5s';

ALTER TABLE yocto_pr_values
    DROP CONSTRAINT yocto_pr_values_pkey,
    DROP CONSTRAINT yocto_pr_values_domain_id_version_pkgarch_value_key,
    ADD PRIMARY KEY (domain_id, version, pkgarch, value);

CREATE INDEX yocto_pr_values_checksum_history_idx
    ON yocto_pr_values (domain_id, version, pkgarch, checksum, value);
