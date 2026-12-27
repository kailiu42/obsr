SELECT r.id AS repository_id, r.name AS repository, a.arch,
       COALESCE(t.requested_generation, 0) AS requested_generation,
       p.id AS plan_id, p.generation AS plan_generation, p.created_at AS plan_created_at,
       p.failure IS NOT NULL AS plan_failed,
       resolving.id AS resolve_id, resolving.state AS resolve_state,
       resolving.created_at AS resolve_created_at,
       planning.id AS planning_id, planning.state AS planning_state,
       planning.created_at AS planning_created_at, planning.generation AS planning_generation,
       s.state AS prpa_state, s.details, s.dirty, s.checked_at,
       NULLIF(s.lastcheck -> 'yocto_plan_id', 'null'::jsonb)::text AS checked_plan_id
FROM projects prj
JOIN yocto_projects y ON y.project_id = prj.id AND y.role = 'composition'
JOIN repositories r ON r.project_id = prj.id
JOIN repository_architectures a ON a.repository_id = r.id
LEFT JOIN yocto_targets t ON t.repository_id = r.id AND t.arch = a.arch
LEFT JOIN yocto_plans p ON p.id = t.current_plan_id
LEFT JOIN prpa_state s ON s.repository_id = r.id AND s.arch = a.arch
LEFT JOIN LATERAL (
    SELECT q.id, q.state, q.created_at
    FROM yocto_tasks q
    WHERE q.repository_id = t.repository_id AND q.arch = t.arch
      AND q.kind = 'resolve' AND q.state IN ('pending', 'running')
    ORDER BY q.id DESC LIMIT 1
) resolving ON true
LEFT JOIN yocto_tasks planning ON planning.repository_id = t.repository_id AND planning.arch = t.arch
    AND planning.kind = 'plan' AND planning.state IN ('pending', 'running')
WHERE prj.id = $1 AND prj.deleted_at IS NULL
  AND ($2::text IS NULL OR r.name = $2)
  AND ($3::text IS NULL OR a.arch = $3)
ORDER BY r.name, a.position
