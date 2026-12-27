SELECT h.plan_id, h.status = 'succeeded' AS succeeded, h.adopted_at,
       p.finished_at, p.plan_digest, p.config_rev, p.sources::text AS sources
FROM yocto_unit_history h
JOIN repositories r ON r.id = h.repository_id AND r.project_id = $1
JOIN projects composition ON composition.id = r.project_id AND composition.deleted_at IS NULL
JOIN yocto_projects y ON y.project_id = composition.id AND y.role = 'composition'
LEFT JOIN yocto_history_provenance p ON p.repository_id = h.repository_id
    AND p.arch = h.arch AND p.job_id = h.job_id AND p.attempt = h.attempt
    AND p.adopted_at = h.adopted_at AND p.plan_id = h.plan_id
WHERE h.repository_id = $2 AND h.arch = $3 AND h.unit = $4
  AND h.job_id = $5 AND h.attempt = $6::bigint
  AND h.status IN ('succeeded', 'finished')
