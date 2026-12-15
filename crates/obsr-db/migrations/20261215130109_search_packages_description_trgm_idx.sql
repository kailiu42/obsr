-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY packages_search_description_trgm_idx before retrying.
CREATE INDEX CONCURRENTLY packages_search_description_trgm_idx ON packages USING gin (description gin_trgm_ops)
    WHERE deleted_at IS NULL;
