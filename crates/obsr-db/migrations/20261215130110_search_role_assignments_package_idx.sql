-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY role_assignments_search_package_idx before retrying.
CREATE INDEX CONCURRENTLY role_assignments_search_package_idx ON role_assignments (package_id, role)
    WHERE package_id IS NOT NULL;
