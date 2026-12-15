k.name, p.name, jsonb_build_object(
    'resource', 'Package', 'title', k.title, 'description', k.description, 'url', k.url,
    'releasename', k.releasename, 'bcntsynctag', k.bcntsynctag,
    'roles', ARRAY(
        SELECT jsonb_build_object('role', a.role, 'user', u.login, 'group', g.title)
        FROM role_assignments a LEFT JOIN users u ON u.id=a.user_id LEFT JOIN groups g ON g.id=a.group_id
        WHERE a.project_id=p.id AND a.package_id=k.id ORDER BY a.role, u.login, g.title
    ),
    'flags', ARRAY(
        SELECT jsonb_build_object('kind', f.kind, 'state', f.state, 'arch', f.arch, 'repository', f.repository)
        FROM flags f WHERE f.project_id=p.id AND f.package_id=k.id ORDER BY f.position
    )
) || coalesce((
    SELECT jsonb_build_object('devel_project', dp.name, 'devel_package', d.name)
    FROM visible_packages d JOIN visible_projects dp ON dp.id=d.project_id
    WHERE d.id=k.devel_package_id AND d.readable
), '{}'::jsonb)
