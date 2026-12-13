SET LOCAL lock_timeout = '5s';

CREATE INDEX packages_devel_package_idx ON packages (devel_package_id)
    WHERE devel_package_id IS NOT NULL;
CREATE INDEX projects_devel_project_idx ON projects (devel_project_id)
    WHERE devel_project_id IS NOT NULL;
CREATE INDEX project_links_linked_project_idx ON project_links (linked_project_id);
