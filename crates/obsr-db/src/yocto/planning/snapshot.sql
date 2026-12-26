SELECT t.requested_generation, t.settle_seq, t.current_plan_id,
       to_jsonb(c) AS cursor,
       CASE WHEN $3 AND desired.id IS NOT NULL THEN
           jsonb_build_object('id', desired.id, 'digest', desired.digest)
       END AS desired,
       CASE WHEN effective.id IS NOT NULL THEN
           jsonb_build_object('id', effective.id, 'digest', effective.digest,
                              'generation', COALESCE(c.effective_generation, recent.generation),
                              'settled_at', CASE
                                  WHEN recent.context_id = effective.id
                                   AND recent.generation = COALESCE(c.effective_generation, recent.generation)
                                  THEN recent.settled_at END)
       END AS effective,
       CASE WHEN $3 AND p.id IS NOT NULL THEN
           jsonb_build_object('id', p.id, 'task_id', p.task_id, 'generation', p.generation,
                              'settled_at', p.settled_at, 'context_digest', installed.digest,
                              'blob_sha256', p.blob_sha256, 'failure', p.failure)
       END AS current_plan,
       CASE WHEN ready.id IS NOT NULL THEN
           jsonb_build_object('task_id', ready.id, 'attempt', ready.attempt, 'state', ready.state,
                              'generation', ready.generation, 'settled_at', ready.settled_at,
                              'context_id', rc.id, 'digest', rc.digest, 'inputs', rc.inputs,
                              'output', ready.output)
       END AS ready_plan,
       recent.id AS latest_plan_task_id,
       COALESCE(recent.state IN ('pending', 'running'), false) AS plan_active,
       active.id AS active_resolve_id,
       CASE WHEN $3 AND active.id IS NOT NULL THEN
           jsonb_build_object('task_id', active.id, 'attempt', active.attempt, 'state', active.state,
                              'context_id', ac.id, 'digest', ac.digest, 'inputs', ac.inputs)
       END AS active_resolve,
       CASE WHEN completed.id IS NOT NULL THEN
           jsonb_build_object('task_id', completed.id, 'attempt', completed.attempt,
                              'state', completed.state, 'context_id', cc.id, 'digest', cc.digest,
                              'inputs', cc.inputs, 'output', completed.output,
                              'completed_unix_seconds', floor(extract(epoch FROM completed.updated_at))::bigint)
       END AS completed_resolve
FROM yocto_targets t
LEFT JOIN yocto_planning_cursors c USING (repository_id, arch)
LEFT JOIN yocto_contexts desired ON desired.id = c.desired_context_id
LEFT JOIN yocto_plans p ON p.id = t.current_plan_id
LEFT JOIN yocto_contexts installed ON installed.id = p.context_id
LEFT JOIN LATERAL (
    SELECT q.id, q.context_id, q.generation, q.settled_at, q.state FROM yocto_tasks q
    WHERE q.repository_id = t.repository_id AND q.arch = t.arch AND q.kind = 'plan'
    ORDER BY q.id DESC LIMIT 1
) recent ON true
LEFT JOIN yocto_contexts effective ON effective.id = COALESCE(c.effective_context_id, recent.context_id)
LEFT JOIN LATERAL (
    SELECT q.id, q.context_id, q.generation, q.settled_at, q.attempt, q.state, q.output
    FROM yocto_tasks q
    WHERE $3 AND q.repository_id = t.repository_id AND q.arch = t.arch AND q.kind = 'plan'
      AND q.state IN ('succeeded', 'failed') AND q.generation > COALESCE(p.generation, 0)
    ORDER BY q.generation DESC LIMIT 1
) ready ON true
LEFT JOIN yocto_contexts rc ON rc.id = ready.context_id
LEFT JOIN LATERAL (
    SELECT q.id, q.context_id, q.attempt, q.state FROM yocto_tasks q
    WHERE q.repository_id = t.repository_id AND q.arch = t.arch AND q.kind = 'resolve'
      AND q.state IN ('pending', 'running')
    ORDER BY q.id DESC LIMIT 1
) active ON true
LEFT JOIN yocto_contexts ac ON $3 AND ac.id = active.context_id
LEFT JOIN yocto_tasks completed ON completed.id = CASE WHEN $3 THEN COALESCE((
    SELECT q.id FROM yocto_tasks q
    WHERE q.id = c.resolve_task_id AND NOT c.resolve_consumed
      AND q.state IN ('succeeded', 'failed', 'cancelled')
), (
    SELECT q.id
    FROM yocto_tasks q
    WHERE q.repository_id = t.repository_id AND q.arch = t.arch AND q.kind = 'resolve'
      AND q.state IN ('succeeded', 'failed', 'cancelled')
    ORDER BY q.id DESC LIMIT 1
)) END
LEFT JOIN yocto_contexts cc ON cc.id = completed.context_id
WHERE t.repository_id = $1 AND t.arch = $2
