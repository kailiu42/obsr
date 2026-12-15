-- no-transaction
-- Reserve space for both GIN generations until the old indexes are dropped.
-- After an interruption, confirm no migration is running and remove only an
-- invalid shadow with DROP INDEX CONCURRENTLY projects_search_fts_v2_idx.
-- If this version was already recorded, rerun this CREATE before migrating.
CREATE INDEX CONCURRENTLY IF NOT EXISTS projects_search_fts_v2_idx ON projects USING gin
    (search_lexemes_v2(name || ' ' || title || ' ' || description))
    WHERE deleted_at IS NULL;
