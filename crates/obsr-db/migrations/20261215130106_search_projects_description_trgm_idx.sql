-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY projects_search_description_trgm_idx before retrying.
CREATE INDEX CONCURRENTLY projects_search_description_trgm_idx ON projects USING gin (description gin_trgm_ops)
    WHERE deleted_at IS NULL;
