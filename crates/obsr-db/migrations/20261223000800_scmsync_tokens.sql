SET LOCAL lock_timeout = '5s';

ALTER TABLE trigger_tokens
    ADD COLUMN project_id bigint REFERENCES projects (id) ON DELETE RESTRICT,
    DROP CONSTRAINT trigger_tokens_operation_check,
    ADD CONSTRAINT trigger_tokens_operation_check
        CHECK (operation IN ('rebuild', 'runservice', 'release', 'scmsync')) NOT VALID,
    ADD CONSTRAINT trigger_tokens_binding_check
        CHECK (project_id IS NULL OR (package_id IS NULL AND operation = 'scmsync')) NOT VALID;

CREATE INDEX trigger_tokens_project_idx ON trigger_tokens (project_id) WHERE project_id IS NOT NULL;

CREATE OR REPLACE FUNCTION check_trigger_token_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.owner_id, NEW.project_id, NEW.package_id, NEW.operation, NEW.digest) IS DISTINCT FROM
       (OLD.id, OLD.owner_id, OLD.project_id, OLD.package_id, OLD.operation, OLD.digest) THEN
        RAISE check_violation USING CONSTRAINT = 'trigger_tokens_identity_immutable',
            MESSAGE = 'trigger token identity and scope are immutable';
    END IF;
    IF OLD.state = 'revoked' AND
       (NEW.state, NEW.revoked_at) IS DISTINCT FROM (OLD.state, OLD.revoked_at) THEN
        RAISE check_violation USING CONSTRAINT = 'trigger_tokens_revocation_immutable',
            MESSAGE = 'trigger token revocation is irreversible';
    END IF;
    RETURN NEW;
END
$$;

ALTER TABLE trigger_invocations
    DROP CONSTRAINT trigger_invocations_target_check,
    ADD CONSTRAINT trigger_invocations_target_check
        CHECK (num_nonnulls(project_id, package_id) = 1) NOT VALID;
