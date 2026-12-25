-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY yocto_tasks_active_resolve_idx before retrying.
-- Not unique: pre-cursor deployments may have outstanding legacy resolves.
CREATE INDEX CONCURRENTLY yocto_tasks_active_resolve_idx
    ON yocto_tasks (repository_id, arch, id DESC)
    WHERE kind = 'resolve' AND state IN ('pending', 'running');
