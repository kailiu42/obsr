SELECT DISTINCT y.domain_id AS "domain_id!", p.blob_sha256 AS "blob_sha256!"
FROM yocto_plans p
JOIN repositories r ON r.id = p.repository_id
JOIN yocto_projects y ON y.project_id = r.project_id
WHERE y.domain_id = ANY($1::bigint[]) AND p.blob_sha256 IS NOT NULL
  AND ($2::bigint IS NULL OR (y.domain_id, p.blob_sha256) > ($2, $3::text))
ORDER BY 1, 2
LIMIT $4
