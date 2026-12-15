-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY packages_search_fts_idx before retrying.
CREATE INDEX CONCURRENTLY packages_search_fts_idx ON packages USING gin
    (search_lexemes(name || ' ' || title || ' ' || description))
    WHERE deleted_at IS NULL;
