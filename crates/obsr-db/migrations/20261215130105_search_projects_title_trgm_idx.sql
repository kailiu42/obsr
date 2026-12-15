-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY projects_search_title_trgm_idx before retrying.
CREATE INDEX CONCURRENTLY projects_search_title_trgm_idx ON projects USING gin (title gin_trgm_ops)
    WHERE deleted_at IS NULL;
