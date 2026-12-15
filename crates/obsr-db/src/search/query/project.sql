p.name, NULL::text, jsonb_build_object(
    'resource', 'Project', 'kind', p.kind, 'title', p.title, 'description', p.description, 'url', p.url,
    'devel_project', (SELECT d.name FROM visible_projects d WHERE d.id=p.devel_project_id),
    'links', ARRAY(
        SELECT jsonb_build_object('project', d.name, 'vrevmode', l.vrevmode)
        FROM project_links l JOIN visible_projects d ON d.id=l.linked_project_id
        WHERE l.project_id=p.id ORDER BY l.position
    ),
    'repositories', ARRAY(
        SELECT jsonb_build_object(
            'name', r.name, 'block', r.block, 'rebuild', r.rebuild, 'linkedbuild', r.linkedbuild,
            'architectures', ARRAY(SELECT arch FROM repository_architectures WHERE repository_id=r.id ORDER BY position),
            'targets', ARRAY(
                SELECT jsonb_build_object('project', tp.name, 'repository', tr.name, 'kind', edge.kind)
                FROM (
                    SELECT kind, position, target_repository_id FROM repository_paths WHERE repository_id=r.id
                    UNION ALL
                    SELECT 'releasetarget', position, target_repository_id FROM repository_release_targets WHERE repository_id=r.id
                ) edge JOIN visible_repositories tr ON tr.id=edge.target_repository_id
                JOIN visible_projects tp ON tp.id=tr.project_id ORDER BY edge.kind, edge.position
            )
        ) FROM visible_repositories r WHERE r.project_id=p.id ORDER BY r.name
    ),
    'roles', ARRAY(
        SELECT jsonb_build_object('role', a.role, 'user', u.login, 'group', g.title)
        FROM role_assignments a LEFT JOIN users u ON u.id=a.user_id LEFT JOIN groups g ON g.id=a.group_id
        WHERE a.project_id=p.id AND a.package_id IS NULL ORDER BY a.role, u.login, g.title
    ),
    'flags', ARRAY(
        SELECT jsonb_build_object('kind', f.kind, 'state', f.state, 'arch', f.arch, 'repository', f.repository)
        FROM flags f WHERE f.project_id=p.id AND f.package_id IS NULL ORDER BY f.position
    )
)
