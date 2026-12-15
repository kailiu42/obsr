-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY tasks_search_backfill_id_idx before retrying.
CREATE INDEX CONCURRENTLY tasks_search_backfill_id_idx ON tasks (id)
    WHERE queue = 'search.backfill.v1' AND state IN ('pending', 'running');
