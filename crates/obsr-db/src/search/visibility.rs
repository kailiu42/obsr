use crate::source::projects::ProjectViewer;

pub(super) fn viewer_params(viewer: ProjectViewer) -> (bool, Option<i64>) {
    match viewer {
        ProjectViewer::Anonymous => (false, None),
        ProjectViewer::User { user_id } => (false, Some(user_id)),
        ProjectViewer::Admin => (true, None),
    }
}

// Match obsr-api's authz scopes: visibility only consults the immediate project
// and accepts any role there. Source access accepts a reader on the package
// or in the project hierarchy, including ancestors that aren't themselves visible.
pub(super) const VISIBLE: &str = "WITH viewer AS (SELECT $1::boolean AS admin, $2::bigint AS uid),
viewer_roles AS (
    SELECT r.project_id, r.package_id, r.role
      FROM viewer v JOIN role_assignments r ON r.user_id = v.uid
    UNION ALL
    SELECT r.project_id, r.package_id, r.role
      FROM viewer v
      JOIN group_members m ON m.user_id = v.uid
      JOIN role_assignments r ON r.group_id = m.group_id
),
visible_projects AS NOT MATERIALIZED (
    SELECT p.*
      FROM projects p CROSS JOIN viewer v
     WHERE p.deleted_at IS NULL
       AND (v.admin OR NOT EXISTS (
                SELECT 1 FROM flags f
                 WHERE f.project_id = p.id AND f.package_id IS NULL
                   AND f.kind = 'access' AND f.state = 'disable'
            ) OR EXISTS (
                SELECT 1 FROM viewer_roles r
                 WHERE r.project_id = p.id AND r.package_id IS NULL
            ))
),
visible_packages AS NOT MATERIALIZED (
    SELECT k.*,
           (v.admin OR NOT EXISTS (
                SELECT 1 FROM flags f
                 WHERE f.project_id = p.id AND (f.package_id IS NULL OR f.package_id = k.id)
                   AND f.kind = 'sourceaccess' AND f.state = 'disable'
                   AND f.repository IS NULL AND f.arch IS NULL
            ) OR EXISTS (
                SELECT 1 FROM users u
                 WHERE u.id = v.uid AND starts_with(p.name, 'home:')
                   AND u.login = split_part(p.name, ':', 2)
            ) OR EXISTS (
                SELECT 1 FROM viewer_roles r JOIN projects a ON a.id = r.project_id
                 WHERE r.role = 'reader' AND a.deleted_at IS NULL
                   AND ((r.package_id IS NULL AND (a.id = p.id OR starts_with(p.name, a.name || ':')))
                        OR r.package_id = k.id)
            )) AS readable
      FROM packages k JOIN visible_projects p ON p.id = k.project_id CROSS JOIN viewer v
     WHERE k.deleted_at IS NULL
),
visible_repositories AS NOT MATERIALIZED (
    SELECT r.*
      FROM repositories r JOIN visible_projects p ON p.id = r.project_id
)";
