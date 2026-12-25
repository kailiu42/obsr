-- no-transaction
-- After a failed build, DROP INDEX CONCURRENTLY yocto_tasks_ready_plan_idx before retrying.
CREATE INDEX CONCURRENTLY yocto_tasks_ready_plan_idx
    ON yocto_tasks (repository_id, arch, generation DESC)
    WHERE kind = 'plan' AND state IN ('succeeded', 'failed');
