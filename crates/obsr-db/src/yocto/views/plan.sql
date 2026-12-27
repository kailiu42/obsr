SELECT p.id, p.task_id, p.generation, p.settled_at, p.created_at,
       p.id IS NOT DISTINCT FROM t.current_plan_id AS is_current,
       p.blob_sha256, p.failure, p.stats, p.context_id, c.digest, c.inputs::text AS inputs,
       CASE WHEN s.repository_id IS NOT NULL THEN (
           SELECT COALESCE(jsonb_object_agg(code, amount), '{}'::jsonb)
           FROM (
               SELECT status ->> 'code' AS code, count(*) AS amount
               FROM jsonb_each(s.packstatus -> 'packages') AS packages(unit, status)
               GROUP BY status ->> 'code'
           ) counts
       ) END::text AS status_counts
FROM yocto_targets t
JOIN yocto_plans p ON p.repository_id = t.repository_id AND p.arch = t.arch
    AND p.id = COALESCE($3::bigint, t.current_plan_id)
JOIN yocto_contexts c ON c.id = p.context_id
LEFT JOIN prpa_state s ON s.repository_id = t.repository_id AND s.arch = t.arch
    AND p.id = t.current_plan_id AND s.lastcheck -> 'yocto_plan_id' = to_jsonb(p.id)
WHERE t.repository_id = $1 AND t.arch = $2
