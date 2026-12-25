SET LOCAL lock_timeout = '5s';

CREATE TABLE yocto_planning_cursors (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    version bigint NOT NULL CHECK (version > 0),
    desired_context_id bigint NOT NULL,
    desired_resolve boolean NOT NULL,
    input_round bigint NOT NULL CHECK (input_round > 0),
    effective_context_id bigint,
    effective_generation bigint CHECK (effective_generation > 0),
    effective_round bigint CHECK (effective_round BETWEEN 1 AND input_round),
    resolve_task_id bigint,
    resolve_context_id bigint,
    resolve_round bigint CHECK (resolve_round BETWEEN 1 AND input_round),
    resolve_consumed boolean NOT NULL,
    PRIMARY KEY (repository_id, arch),
    FOREIGN KEY (repository_id, arch) REFERENCES yocto_targets (repository_id, arch)
        ON DELETE CASCADE,
    FOREIGN KEY (desired_context_id, repository_id, arch)
        REFERENCES yocto_contexts (id, repository_id, arch) ON DELETE CASCADE,
    FOREIGN KEY (effective_context_id, repository_id, arch)
        REFERENCES yocto_contexts (id, repository_id, arch) ON DELETE CASCADE,
    FOREIGN KEY (resolve_task_id, resolve_context_id, repository_id, arch)
        REFERENCES yocto_tasks (id, context_id, repository_id, arch) ON DELETE CASCADE,
    CHECK ((effective_context_id IS NULL) = (effective_round IS NULL)
        AND (effective_context_id IS NULL) = (effective_generation IS NULL)),
    CHECK ((resolve_task_id IS NULL) = (resolve_context_id IS NULL)
        AND (resolve_task_id IS NULL) = (resolve_round IS NULL)
        AND (resolve_task_id IS NOT NULL OR NOT resolve_consumed))
);

-- Target-scoped recovery walks only one kind of task, newest first.
CREATE INDEX yocto_tasks_target_kind_idx
    ON yocto_tasks (repository_id, arch, kind, id DESC);

-- Not unique: pre-cursor deployments may have outstanding legacy resolves.
CREATE INDEX yocto_tasks_active_resolve_idx ON yocto_tasks (repository_id, arch, id DESC)
    WHERE kind = 'resolve' AND state IN ('pending', 'running');
