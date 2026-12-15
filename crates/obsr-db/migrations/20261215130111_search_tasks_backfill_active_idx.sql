-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY tasks_search_backfill_active_idx before retrying.
CREATE INDEX CONCURRENTLY tasks_search_backfill_active_idx ON tasks (unique_key)
    WHERE queue = 'search.backfill.v1' AND state IN ('pending', 'running');
