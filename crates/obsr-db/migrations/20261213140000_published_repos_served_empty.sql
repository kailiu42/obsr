SET LOCAL lock_timeout = '5s';

ALTER TABLE published_repos
    ADD COLUMN served_empty boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT published_repos_served_empty_check CHECK (
        NOT served_empty OR current_snapshot IS NOT NULL
    ) NOT VALID;
