WITH selected AS (
    SELECT p.id, p.repository_id, p.arch, p.dispatched, p.dispatched_job_count
    FROM yocto_targets t
    JOIN repositories r ON r.id = t.repository_id
    JOIN projects prj ON prj.id = r.project_id AND prj.deleted_at IS NULL
    JOIN yocto_projects y ON y.project_id = prj.id AND y.role = 'composition'
    JOIN yocto_plans p ON p.repository_id = t.repository_id AND p.arch = t.arch
        AND p.id = COALESCE($4::bigint, t.current_plan_id)
    WHERE prj.id = $1 AND t.repository_id = $2 AND t.arch = $3
)
SELECT p.id AS plan_id, p.dispatched, p.dispatched_job_count, retained.count AS retained_jobs,
       jobs.*
FROM selected p
CROSS JOIN LATERAL (
    SELECT count(DISTINCT j.id)
    FROM yocto_job_units u
    JOIN build_jobs j ON j.id = u.job_id AND j.kind = 'yocto_build'
        AND j.repository_id = p.repository_id AND j.arch = p.arch
    WHERE p.dispatched AND u.plan_id = p.id
) retained
LEFT JOIN LATERAL (
    SELECT j.id, j.attempt, j.state, j.cancel_mode, j.cancel_requested_at,
           j.task_spec ->> 'mode' AS mode, j.task_spec ->> 'mode_reason' AS mode_reason,
           s.attempt AS settlement_attempt,
           CASE WHEN j.state IN ('dispatched', 'building') AND j.cancel_requested_at IS NULL
                     AND j.lease_expires_at > statement_timestamp()
                THEN j.lease_id END AS active_lease_id
    FROM build_jobs j
    LEFT JOIN yocto_job_settlements s ON s.job_id = j.id
    WHERE p.dispatched AND j.kind = 'yocto_build'
      AND j.repository_id = p.repository_id AND j.arch = p.arch
      AND ($5::bigint IS NULL OR j.id > $5)
      AND EXISTS (
          SELECT FROM yocto_job_units u WHERE u.plan_id = p.id AND u.job_id = j.id
      )
    ORDER BY j.id
    LIMIT $6
) jobs ON true
ORDER BY jobs.id
