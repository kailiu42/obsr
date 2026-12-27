WITH page AS (
    SELECT p.id AS project_id, p.name AS project, r.id AS repository_id,
           r.name AS repository, t.arch, plan.id AS plan_id, plan.generation,
           u.unit, u.pn, s.id AS snapshot_id, s.commit_sha, matches.positions
    FROM yocto_targets t
    JOIN repository_architectures a USING (repository_id, arch)
    JOIN repositories r ON r.id = t.repository_id
    JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
    JOIN yocto_projects y ON y.project_id = p.id AND y.role = 'composition'
    JOIN yocto_plans plan ON plan.id = t.current_plan_id AND plan.blob_sha256 IS NOT NULL
    JOIN yocto_contexts c ON c.id = plan.context_id
    CROSS JOIN LATERAL (
        SELECT extra.project, extra.snapshot_id
        FROM jsonb_to_recordset(c.inputs->'layers') AS extra(project text, snapshot_id bigint)
        UNION ALL
        -- The bundled core is not a configured layer. Use the same report
        -- name as scheduler ingest, but resolve ownership via the snapshot ID.
        SELECT COALESCE(c.inputs->>'core_project', 'obsr:oe-core'),
               (c.inputs->'core_snapshot'->>'snapshot_id')::bigint
    ) layer
    JOIN yocto_layer_snapshots s ON s.id = layer.snapshot_id AND s.project_id = $1
    JOIN yocto_plan_units u ON u.plan_id = plan.id
    CROSS JOIN LATERAL (
        SELECT jsonb_agg(position ORDER BY position NULLS FIRST) AS positions
        FROM (
            SELECT NULL::bigint AS position
            WHERE u.layer = layer.project AND EXISTS (
                SELECT 1 FROM yocto_layer_entries e
                WHERE e.snapshot_id = s.id AND e.package_name = $2 AND e.kind = 'recipe'
                  AND u.recipe_path = CASE WHEN s.subdir = '' THEN e.path
                                          ELSE s.subdir || '/' || e.path END
            )
            UNION ALL
            SELECT a.ordinality - 1 AS position
            FROM jsonb_array_elements(u.appends) WITH ORDINALITY AS a(append, ordinality)
            WHERE a.append->>'layer' = layer.project AND EXISTS (
                SELECT 1 FROM yocto_layer_entries e
                WHERE e.snapshot_id = s.id AND e.package_name = $2 AND e.kind = 'append'
                  AND a.append->>'path' = CASE WHEN s.subdir = '' THEN e.path
                                               ELSE s.subdir || '/' || e.path END
            )
        ) matched
    ) matches
    WHERE matches.positions IS NOT NULL
      AND ($3::bigint IS NULL OR (t.repository_id, t.arch COLLATE "C", u.unit COLLATE "C")
          > ($3, $4::text, $5::text))
    ORDER BY t.repository_id, t.arch COLLATE "C", u.unit COLLATE "C"
    LIMIT $6
)
SELECT page.project_id, page.project, page.repository_id, page.repository, page.arch,
       page.plan_id, page.generation, page.unit, page.pn, page.snapshot_id,
       page.commit_sha, page.positions::text,
       (status.packstatus->'packages'->page.unit)::text AS status
FROM page
LEFT JOIN prpa_state status ON status.repository_id = page.repository_id
                           AND status.arch = page.arch
                           AND status.lastcheck->'yocto_plan_id' = to_jsonb(page.plan_id)
ORDER BY page.repository_id, page.arch COLLATE "C", page.unit COLLATE "C"
