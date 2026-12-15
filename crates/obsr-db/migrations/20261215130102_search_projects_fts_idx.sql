-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY projects_search_fts_idx before retrying.
CREATE INDEX CONCURRENTLY projects_search_fts_idx ON projects USING gin
    (to_tsvector('pg_catalog.simple'::regconfig, name || ' ' || title || ' ' || description))
    WHERE deleted_at IS NULL;
