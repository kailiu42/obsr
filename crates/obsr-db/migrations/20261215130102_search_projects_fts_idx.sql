-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY projects_search_fts_idx before retrying.
CREATE INDEX CONCURRENTLY projects_search_fts_idx ON projects USING gin
    (search_lexemes(name || ' ' || title || ' ' || description))
    WHERE deleted_at IS NULL;
