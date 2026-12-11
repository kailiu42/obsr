SET LOCAL lock_timeout = '5s';

CREATE INDEX flags_hidden_project_idx ON flags (project_id)
    WHERE kind = 'access' AND state = 'disable' AND package_id IS NULL;
