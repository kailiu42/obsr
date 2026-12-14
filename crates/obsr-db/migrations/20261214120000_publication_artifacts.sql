SET LOCAL lock_timeout = '5s';

ALTER TABLE sign_tasks
    ADD COLUMN signed_outputs jsonb,
    ADD CONSTRAINT sign_tasks_signed_outputs_check CHECK (
        signed_outputs IS NULL OR (state = 'succeeded' AND jsonb_typeof(signed_outputs) = 'object')
    ) NOT VALID;

ALTER TABLE published_repos
    ADD COLUMN policy_digest text COLLATE "C",
    ADD CONSTRAINT published_repos_policy_digest_check CHECK (
        policy_digest IS NULL OR (current_snapshot IS NOT NULL AND policy_digest ~ '^[0-9a-f]{64}$')
    ) NOT VALID;
