SET LOCAL lock_timeout = '5s';

-- Only manual release targets are supported.
CREATE TABLE repository_release_targets (
    repository_id bigint NOT NULL,
    position integer NOT NULL,
    target_repository_id bigint NOT NULL,
    CONSTRAINT repository_release_targets_pkey PRIMARY KEY (repository_id, position),
    CONSTRAINT repository_release_targets_target_key UNIQUE (repository_id, target_repository_id),
    CONSTRAINT repository_release_targets_repository_fk FOREIGN KEY (repository_id) REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT repository_release_targets_target_fk FOREIGN KEY (target_repository_id) REFERENCES repositories (id) ON DELETE RESTRICT,
    CONSTRAINT repository_release_targets_position_check CHECK (position >= 0)
);

CREATE INDEX repository_release_targets_target_idx ON repository_release_targets (target_repository_id);
