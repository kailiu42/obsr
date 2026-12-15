SET LOCAL lock_timeout = '5s';

CREATE TABLE attribute_namespaces (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT attribute_namespaces_pk PRIMARY KEY,
    name text COLLATE "C" NOT NULL CONSTRAINT attribute_namespaces_name_key UNIQUE
);

CREATE TABLE attribute_types (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT attribute_types_pk PRIMARY KEY,
    namespace_id bigint NOT NULL
        CONSTRAINT attribute_types_namespace_fk REFERENCES attribute_namespaces (id) ON DELETE CASCADE,
    name text COLLATE "C" NOT NULL,
    description text,
    value_count bigint CONSTRAINT attribute_types_value_count_ck CHECK (value_count BETWEEN 0 AND 4294967295),
    allowed text[] NOT NULL DEFAULT '{}',
    defaults text[] NOT NULL DEFAULT '{}',
    issue_list boolean NOT NULL DEFAULT false,
    CONSTRAINT attribute_types_name_key UNIQUE (namespace_id, name)
);

CREATE TABLE attribute_rules (
    namespace_id bigint
        CONSTRAINT attribute_rules_namespace_fk REFERENCES attribute_namespaces (id) ON DELETE CASCADE,
    type_id bigint
        CONSTRAINT attribute_rules_type_fk REFERENCES attribute_types (id) ON DELETE CASCADE,
    position bigint NOT NULL CONSTRAINT attribute_rules_position_ck CHECK (position >= 0),
    user_id bigint CONSTRAINT attribute_rules_user_fk REFERENCES users (id),
    group_id bigint CONSTRAINT attribute_rules_group_fk REFERENCES groups (id),
    role text COLLATE "C"
        CONSTRAINT attribute_rules_role_ck CHECK (role IN ('maintainer', 'bugowner', 'reviewer', 'downloader', 'reader')),
    CONSTRAINT attribute_rules_owner_ck CHECK (num_nonnulls(namespace_id, type_id) = 1),
    CONSTRAINT attribute_rules_subject_ck CHECK (num_nonnulls(user_id, group_id, role) > 0),
    CONSTRAINT attribute_rules_role_scope_ck CHECK (role IS NULL OR type_id IS NOT NULL)
);

CREATE UNIQUE INDEX attribute_rules_namespace_position_key
    ON attribute_rules (namespace_id, position) WHERE namespace_id IS NOT NULL;
CREATE UNIQUE INDEX attribute_rules_type_position_key
    ON attribute_rules (type_id, position) WHERE type_id IS NOT NULL;
CREATE INDEX attribute_rules_user_idx ON attribute_rules (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX attribute_rules_group_idx ON attribute_rules (group_id) WHERE group_id IS NOT NULL;

CREATE TABLE attribute_instances (
    id bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT attribute_instances_pk PRIMARY KEY,
    project_id bigint NOT NULL
        CONSTRAINT attribute_instances_project_fk REFERENCES projects (id) ON DELETE CASCADE,
    package_id bigint,
    "binary" text COLLATE "C",
    type_id bigint NOT NULL
        CONSTRAINT attribute_instances_type_fk REFERENCES attribute_types (id) ON DELETE CASCADE,
    CONSTRAINT attribute_instances_package_fk FOREIGN KEY (package_id, project_id)
        REFERENCES packages (id, project_id) ON DELETE CASCADE,
    CONSTRAINT attribute_instances_binary_ck CHECK ("binary" IS NULL OR (package_id IS NOT NULL AND "binary" <> '')),
    CONSTRAINT attribute_instances_scope_key UNIQUE NULLS NOT DISTINCT (project_id, package_id, "binary", type_id)
);

CREATE INDEX attribute_instances_type_scope_idx
    ON attribute_instances (type_id, project_id, package_id, "binary");

CREATE TABLE attribute_values (
    instance_id bigint NOT NULL
        CONSTRAINT attribute_values_instance_fk REFERENCES attribute_instances (id) ON DELETE CASCADE,
    position bigint NOT NULL CONSTRAINT attribute_values_position_ck CHECK (position >= 0),
    value text NOT NULL,
    CONSTRAINT attribute_values_pk PRIMARY KEY (instance_id, position)
);

CREATE TABLE attribute_issues (
    instance_id bigint NOT NULL
        CONSTRAINT attribute_issues_instance_fk REFERENCES attribute_instances (id) ON DELETE CASCADE,
    position bigint NOT NULL CONSTRAINT attribute_issues_position_ck CHECK (position >= 0),
    name text COLLATE "C" NOT NULL,
    tracker text COLLATE "C" NOT NULL,
    CONSTRAINT attribute_issues_pk PRIMARY KEY (instance_id, position)
);

CREATE VIEW live_attribute_instances AS
SELECT i.project_id, i.package_id, i."binary", n.name AS namespace, t.name,
       ARRAY(SELECT value FROM attribute_values WHERE instance_id = i.id ORDER BY position) AS vals,
       ARRAY(SELECT name FROM attribute_issues WHERE instance_id = i.id ORDER BY position) AS issue_names,
       ARRAY(SELECT tracker FROM attribute_issues WHERE instance_id = i.id ORDER BY position) AS trackers
FROM attribute_instances AS i
JOIN attribute_types AS t ON t.id = i.type_id
JOIN attribute_namespaces AS n ON n.id = t.namespace_id
JOIN projects AS p ON p.id = i.project_id
LEFT JOIN packages AS k ON k.id = i.package_id
WHERE p.deleted_at IS NULL AND k.deleted_at IS NULL;

ALTER TABLE meta_revision_files
    DROP CONSTRAINT meta_revision_files_name_ck,
    ADD CONSTRAINT meta_revision_files_name_ck CHECK (name IN ('_meta', '_attribute')) NOT VALID;
