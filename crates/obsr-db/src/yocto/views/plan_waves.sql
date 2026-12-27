WITH page AS (
    SELECT p.id, p.generation, p.repository_id, p.arch, p.dispatched_job_count,
           p.wave_mode, p.wave_mode_reason::text AS mode_reason,
           CASE WHEN p.wave_completed_at >= p.wave_enqueued_at THEN
               (extract(epoch FROM (p.wave_completed_at - p.wave_enqueued_at)) * 1000000)::bigint
           END AS elapsed_micros
    FROM yocto_plans p
    JOIN repositories r ON r.id = p.repository_id
    JOIN projects prj ON prj.id = r.project_id AND prj.deleted_at IS NULL
    JOIN yocto_projects y ON y.project_id = prj.id AND y.role = 'composition'
    WHERE prj.id = $1 AND p.repository_id = $2 AND p.arch = $3 AND p.dispatched
      AND ($4::bigint IS NULL OR (p.generation, p.id) < ($4, $5::bigint))
    ORDER BY p.generation DESC, p.id DESC
    LIMIT $6
)
SELECT p.id, p.generation, p.dispatched_job_count, p.wave_mode, p.mode_reason, p.elapsed_micros, counts.*
FROM page p
CROSS JOIN LATERAL (
    SELECT count(DISTINCT j.id) AS retained_jobs,
           count(u.unit) AS assigned_units,
           count(DISTINCT s.job_id) AS settled_jobs,
           count(*) FILTER (WHERE h.status = 'succeeded') AS succeeded,
           count(*) FILTER (WHERE h.status = 'failed') AS failed,
           count(*) FILTER (WHERE h.status = 'blocked') AS blocked,
           count(*) FILTER (WHERE h.status = 'finished') AS finished
    FROM yocto_job_units u
    JOIN build_jobs j ON j.id = u.job_id AND j.kind = 'yocto_build'
        AND j.repository_id = p.repository_id AND j.arch = p.arch
    LEFT JOIN yocto_job_settlements s ON s.job_id = j.id
    LEFT JOIN yocto_unit_history h ON h.job_id = s.job_id AND h.attempt = s.attempt
        AND h.unit = u.unit AND h.plan_id = p.id
        AND h.repository_id = p.repository_id AND h.arch = p.arch
    WHERE u.plan_id = p.id
) counts
ORDER BY p.generation DESC, p.id DESC
