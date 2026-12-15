-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY packages_live_search_name_idx before retrying.
CREATE INDEX CONCURRENTLY packages_live_search_name_idx ON packages (name, project_id)
    WHERE deleted_at IS NULL;
