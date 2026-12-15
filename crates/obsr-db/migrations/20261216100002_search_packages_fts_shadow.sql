-- no-transaction
-- After an interruption, confirm no migration is running and remove only an
-- invalid shadow with DROP INDEX CONCURRENTLY packages_search_fts_v2_idx.
-- If this version was already recorded, rerun this CREATE before migrating.
CREATE INDEX CONCURRENTLY IF NOT EXISTS packages_search_fts_v2_idx ON packages USING gin
    (search_lexemes_v2(name || ' ' || title || ' ' || description))
    WHERE deleted_at IS NULL;
