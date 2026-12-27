WITH pinned_sources AS (
    SELECT 0::bigint AS position, $7::jsonb->'bitbake' AS input, NULL::text AS report_name
    WHERE $7 IS NOT NULL
    UNION ALL
    SELECT 1, $7->'core_snapshot', COALESCE($7->>'core_project', 'obsr:oe-core')
    WHERE $7 IS NOT NULL
    UNION ALL
    SELECT layer.position + 1, layer.input, layer.input->>'project'
    FROM jsonb_array_elements($7->'layers') WITH ORDINALITY AS layer(input, position)
), verified_sources AS (
    SELECT pinned.position, pinned.report_name, snapshot.id AS snapshot_id, snapshot.subdir,
           jsonb_build_object('project', input.project, 'project_id', project.id,
                              'snapshot_id', snapshot.id, 'commit', snapshot.commit_sha) AS proof
    FROM pinned_sources pinned
    CROSS JOIN LATERAL jsonb_to_record(pinned.input)
        AS input(project text, snapshot_id bigint, "commit" text, subdir text)
    JOIN yocto_layer_snapshots snapshot ON snapshot.id = input.snapshot_id
        AND snapshot.commit_sha = input."commit" AND snapshot.subdir = COALESCE(input.subdir, '')
    -- Never resolve a source by today's owner of a name. Use the immutable
    -- snapshot's owner only, and require that it matches the pinned name.
    JOIN projects project ON project.id = snapshot.project_id AND project.name = input.project
), provenance AS (
    INSERT INTO yocto_history_provenance
        (repository_id, arch, job_id, attempt, finished_at, plan_id, plan_digest, config_rev, sources)
    SELECT $1, $2, $3, $4, job.finished_at, $6, $8, $9,
           (SELECT jsonb_build_object(
               'bitbake', (SELECT proof FROM verified_sources WHERE position = 0),
               'core', (SELECT proof FROM verified_sources WHERE position = 1),
               'layers', COALESCE(
                   jsonb_agg(proof ORDER BY position) FILTER (WHERE position > 1), '[]'::jsonb))
            FROM verified_sources
            HAVING $9::bigint IS NOT NULL AND count(*) >= 2
               AND count(*) = (SELECT count(*) FROM pinned_sources))
    FROM build_jobs job WHERE job.id = $3
    RETURNING adopted_at
)
INSERT INTO yocto_unit_history
    (repository_id, arch, job_id, attempt, unit, plan_id,
     expected_signature, actual_signature, status, details, adopted_at, recipe_version)
SELECT result.repository_id, result.arch, result.job_id, result.job_attempt,
       result.unit, result.plan_id, result.expected_signature, result.actual_signature,
       result.status, result.details, provenance.adopted_at, entry.version
FROM yocto_unit_results result
CROSS JOIN provenance
JOIN yocto_plan_units recipe ON recipe.plan_id = result.plan_id AND recipe.unit = result.unit
LEFT JOIN verified_sources source ON source.report_name = recipe.layer
LEFT JOIN yocto_layer_entries entry ON entry.snapshot_id = source.snapshot_id AND entry.kind = 'recipe'
    AND entry.path = CASE
        WHEN source.subdir = '' THEN recipe.recipe_path
        WHEN starts_with(recipe.recipe_path, source.subdir || '/')
            THEN substr(recipe.recipe_path, char_length(source.subdir) + 2)
    END
WHERE result.repository_id = $1 AND result.arch = $2 AND result.job_id = $3
    AND result.job_attempt = $4 AND result.unit = ANY($5)
