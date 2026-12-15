-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY projects_search_name_trgm_idx before retrying.
CREATE INDEX CONCURRENTLY projects_search_name_trgm_idx ON projects USING gin (name gin_trgm_ops)
    WHERE deleted_at IS NULL;
