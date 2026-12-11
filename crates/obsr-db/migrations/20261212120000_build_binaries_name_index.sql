-- no-transaction
-- If a failed migration leaves the index behind, run
-- DROP INDEX CONCURRENTLY binaries_package_name_idx; before retrying.
CREATE INDEX CONCURRENTLY binaries_package_name_idx ON binaries (repository_id, arch, name) WHERE kind = 'package';
