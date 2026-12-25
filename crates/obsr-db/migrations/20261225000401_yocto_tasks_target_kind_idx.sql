-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY yocto_tasks_target_kind_idx before retrying.
CREATE INDEX CONCURRENTLY yocto_tasks_target_kind_idx
    ON yocto_tasks (repository_id, arch, kind, id DESC);
