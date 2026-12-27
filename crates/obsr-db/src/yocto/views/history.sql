SELECT h.job_id, h.attempt, h.adopted_at, h.plan_id,
       h.expected_signature, h.actual_signature, h.recipe_version,
       p.finished_at, p.plan_digest, p.config_rev, p.sources::text AS sources
FROM yocto_unit_history h
JOIN repositories r ON r.id = h.repository_id AND r.project_id = $1
JOIN projects composition ON composition.id = r.project_id AND composition.deleted_at IS NULL
JOIN yocto_projects y ON y.project_id = composition.id AND y.role = 'composition'
LEFT JOIN yocto_history_provenance p ON p.repository_id = h.repository_id
    AND p.arch = h.arch AND p.job_id = h.job_id AND p.attempt = h.attempt
    AND p.adopted_at = h.adopted_at AND p.plan_id = h.plan_id
WHERE h.repository_id = $2 AND h.arch = $3 AND h.unit = $4 AND h.status = 'succeeded'
  AND ($5::bigint IS NULL
       OR ($7::timestamptz IS NOT NULL AND
            (h.adopted_at IS NULL OR (h.adopted_at, h.job_id, h.attempt) < ($7, $5, $6::bigint)))
       OR ($7::timestamptz IS NULL AND h.adopted_at IS NULL
           AND (h.job_id, h.attempt) < ($5, $6::bigint)))
ORDER BY h.adopted_at DESC NULLS LAST, h.job_id DESC, h.attempt DESC
LIMIT $8
