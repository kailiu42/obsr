SELECT units.*
FROM yocto_targets t
JOIN repositories r ON r.id = t.repository_id
JOIN projects prj ON prj.id = r.project_id AND prj.deleted_at IS NULL
JOIN yocto_projects y ON y.project_id = prj.id AND y.role = 'composition'
JOIN yocto_plans p ON p.repository_id = t.repository_id AND p.arch = t.arch
    AND p.id = COALESCE($4::bigint, t.current_plan_id) AND p.dispatched
JOIN build_jobs j ON j.id = $5 AND j.kind = 'yocto_build'
    AND j.repository_id = p.repository_id AND j.arch = p.arch
LEFT JOIN yocto_job_settlements s ON s.job_id = j.id
LEFT JOIN LATERAL (
    SELECT u.unit, u.expected_signature, h.status
    FROM yocto_job_units u
    LEFT JOIN yocto_unit_history h ON h.job_id = s.job_id AND h.attempt = s.attempt
        AND h.unit = u.unit AND h.plan_id = p.id
        AND h.repository_id = p.repository_id AND h.arch = p.arch
    WHERE u.plan_id = p.id AND u.job_id = j.id
      AND ($6::text IS NULL OR u.unit > $6)
    ORDER BY u.unit
    LIMIT $7
) units ON true
WHERE prj.id = $1 AND t.repository_id = $2 AND t.arch = $3
  AND EXISTS (
      SELECT FROM yocto_job_units u WHERE u.plan_id = p.id AND u.job_id = j.id
  )
ORDER BY units.unit
