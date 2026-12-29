-- RFC-0009 isolated lab. This query records observations only.
-- Save the complete result privately: buildinfo, task_spec, plan and
-- publication rows can contain lab configuration and internal locations.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '10s';

WITH target AS MATERIALIZED (
    SELECT r.id AS repository_id, p.name AS project, r.name AS repository, a.arch
    FROM projects p
    JOIN repositories r ON r.project_id = p.id
    JOIN repository_architectures a ON a.repository_id = r.id
    WHERE p.name = :'project' AND p.deleted_at IS NULL
      AND r.name = :'repository' AND a.arch = :'arch'
)
SELECT jsonb_build_object(
    'target', to_jsonb(t),
    'event_floor', :'event_floor'::bigint,
    'migration_head', (SELECT max(version)::text FROM _sqlx_migrations WHERE success),
    'consumers', (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.name)
        FROM event_consumers c
        WHERE c.name IN ('scheduler:' || t.arch || ':v1', 'scheduler:' || t.arch || ':yocto:v2')),
    'events', (SELECT coalesce(jsonb_agg(jsonb_build_object(
            'cursor', jsonb_build_array(e.tx_id::text::bigint, e.id),
            'created_at', e.created_at, 'version', e.version, 'kind', e.kind, 'payload', e.payload
        ) ORDER BY e.tx_id, e.id), '[]'::jsonb)
        FROM events e
        WHERE e.id > :'event_floor'::bigint
          AND (e.payload->>'project' IN (t.project, :'dependency_project', :'consumer_layer')
               OR e.payload#>>'{target,project}' = t.project)
          AND (coalesce(e.payload->>'repository', e.payload#>>'{target,repository}', t.repository) = t.repository)
          AND (coalesce(e.payload->>'arch', e.payload#>>'{target,arch}', t.arch) = t.arch)),
    'jobs', (SELECT coalesce(jsonb_agg(to_jsonb(j) ORDER BY j.id), '[]'::jsonb)
        FROM build_jobs j WHERE (j.repository_id, j.arch) = (t.repository_id, t.arch)),
    'job_history', (SELECT coalesce(jsonb_agg(to_jsonb(h) ORDER BY h.job_id, h.attempt, h.finished_at), '[]'::jsonb)
        FROM build_job_history h WHERE (h.project_name, h.repository_name, h.arch) = (t.project, t.repository, t.arch)),
    'build_history', (SELECT coalesce(jsonb_agg(to_jsonb(h) ORDER BY h.job_id, h.attempt, h.package_name), '[]'::jsonb)
        FROM build_history h WHERE (h.repository_id, h.arch) = (t.repository_id, t.arch)),
    'build_meta', (SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY m.package_name), '[]'::jsonb)
        FROM build_meta m WHERE (m.repository_id, m.arch) = (t.repository_id, t.arch)),
    'success_meta', (SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY m.package_name), '[]'::jsonb)
        FROM build_success_meta m WHERE (m.repository_id, m.arch) = (t.repository_id, t.arch)),
    'scheduler', (SELECT to_jsonb(s) FROM prpa_state s WHERE (s.repository_id, s.arch) = (t.repository_id, t.arch)),
    'publication', (SELECT to_jsonb(p) FROM published_repos p WHERE p.repository_id = t.repository_id),
    'yocto_target', (SELECT to_jsonb(y) FROM yocto_targets y WHERE (y.repository_id, y.arch) = (t.repository_id, t.arch)),
    'yocto_plan', (SELECT to_jsonb(p) FROM yocto_targets y JOIN yocto_plans p ON p.id = y.current_plan_id
        WHERE (y.repository_id, y.arch) = (t.repository_id, t.arch)),
    'yocto_plan_units', (SELECT coalesce(jsonb_agg(to_jsonb(u) ORDER BY u.unit), '[]'::jsonb)
        FROM yocto_targets y JOIN yocto_plan_units u ON u.plan_id = y.current_plan_id
        WHERE (y.repository_id, y.arch) = (t.repository_id, t.arch)),
    'yocto_job_units', (SELECT coalesce(jsonb_agg(to_jsonb(u) ORDER BY u.job_id, u.unit), '[]'::jsonb)
        FROM build_jobs j JOIN yocto_job_units u ON u.job_id = j.id
        WHERE (j.repository_id, j.arch) = (t.repository_id, t.arch)),
    'yocto_results', (SELECT coalesce(jsonb_agg(to_jsonb(y) ORDER BY y.unit), '[]'::jsonb)
        FROM yocto_unit_results y WHERE (y.repository_id, y.arch) = (t.repository_id, t.arch)),
    'yocto_history', (SELECT coalesce(jsonb_agg(to_jsonb(y) ORDER BY y.job_id, y.attempt, y.unit), '[]'::jsonb)
        FROM yocto_unit_history y WHERE (y.repository_id, y.arch) = (t.repository_id, t.arch)),
    'yocto_imports', (SELECT coalesce(jsonb_agg(to_jsonb(y) ORDER BY y.job_id, y.attempt), '[]'::jsonb)
        FROM yocto_import_commits y WHERE (y.repository_id, y.arch) = (t.repository_id, t.arch)),
    'yocto_published_plans', (SELECT coalesce(jsonb_agg(to_jsonb(y) ORDER BY y.plan_id, y.snapshot), '[]'::jsonb)
        FROM yocto_plan_publication_refs y WHERE (y.repository_id, y.arch) = (t.repository_id, t.arch))
)
FROM target t;

COMMIT;
