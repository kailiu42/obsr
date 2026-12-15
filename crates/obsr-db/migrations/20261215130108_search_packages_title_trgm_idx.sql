-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY packages_search_title_trgm_idx before retrying.
CREATE INDEX CONCURRENTLY packages_search_title_trgm_idx ON packages USING gin (title gin_trgm_ops)
    WHERE deleted_at IS NULL;
