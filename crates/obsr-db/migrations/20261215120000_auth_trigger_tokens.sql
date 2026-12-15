SET LOCAL lock_timeout = '5s';

CREATE TABLE trigger_tokens (
    id bigserial PRIMARY KEY CONSTRAINT trigger_tokens_id_check CHECK (id > 0),
    owner_id bigint NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    package_id bigint REFERENCES packages (id) ON DELETE RESTRICT,
    operation text COLLATE "C" NOT NULL
        CONSTRAINT trigger_tokens_operation_check CHECK (operation IN ('rebuild', 'runservice', 'release')),
    state text COLLATE "C" NOT NULL DEFAULT 'enabled',
    description text NOT NULL,
    version bigint NOT NULL DEFAULT 1 CONSTRAINT trigger_tokens_version_check CHECK (version > 0),
    digest bytea NOT NULL UNIQUE CONSTRAINT trigger_tokens_digest_length CHECK (octet_length(digest) = 32),
    ciphertext bytea,
    nonce bytea,
    key_id text COLLATE "C",
    triggered_at timestamptz,
    revoked_at timestamptz,
    CONSTRAINT trigger_tokens_state_material_check CHECK (
        (state IN ('enabled', 'disabled') AND revoked_at IS NULL
            AND ciphertext IS NOT NULL AND octet_length(ciphertext) > 0
            AND nonce IS NOT NULL AND octet_length(nonce) = 12
            AND key_id IS NOT NULL AND key_id <> '')
        OR (state = 'revoked' AND revoked_at IS NOT NULL
            AND ciphertext IS NULL AND nonce IS NULL AND key_id IS NULL)
    )
);

CREATE INDEX trigger_tokens_owner_idx ON trigger_tokens (owner_id, id);
CREATE INDEX trigger_tokens_package_idx ON trigger_tokens (package_id) WHERE package_id IS NOT NULL;
CREATE INDEX trigger_tokens_key_id_idx ON trigger_tokens (key_id) WHERE key_id IS NOT NULL;

CREATE FUNCTION check_trigger_token_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.owner_id, NEW.package_id, NEW.operation, NEW.digest) IS DISTINCT FROM
       (OLD.id, OLD.owner_id, OLD.package_id, OLD.operation, OLD.digest) THEN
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

CREATE TRIGGER trigger_tokens_check_update BEFORE UPDATE ON trigger_tokens
    FOR EACH ROW EXECUTE FUNCTION check_trigger_token_update();

CREATE TABLE trigger_invocations (
    id bigserial PRIMARY KEY CONSTRAINT trigger_invocations_id_check CHECK (id > 0),
    token_id bigint NOT NULL REFERENCES trigger_tokens (id) ON DELETE RESTRICT,
    project_id bigint REFERENCES projects (id) ON DELETE RESTRICT,
    package_id bigint REFERENCES packages (id) ON DELETE RESTRICT,
    started_at timestamptz NOT NULL,
    finished_at timestamptz,
    result text COLLATE "C" NOT NULL DEFAULT 'started',
    message_digest bytea
        CONSTRAINT trigger_invocations_digest_length CHECK (octet_length(message_digest) = 32),
    CONSTRAINT trigger_invocations_target_check CHECK (
        num_nonnulls(project_id, package_id) = 1
        AND (message_digest IS NULL OR package_id IS NOT NULL)
    ),
    CONSTRAINT trigger_invocations_result_time_check CHECK (
        (result = 'started' AND finished_at IS NULL)
        OR (result IN ('succeeded', 'failed') AND finished_at IS NOT NULL AND finished_at >= started_at)
    )
);

CREATE INDEX trigger_invocations_token_idx ON trigger_invocations (token_id);
CREATE INDEX trigger_invocations_project_idx ON trigger_invocations (project_id) WHERE project_id IS NOT NULL;
CREATE INDEX trigger_invocations_package_idx ON trigger_invocations (package_id);
CREATE INDEX trigger_invocations_replay_idx ON trigger_invocations (token_id, message_digest, started_at DESC)
    WHERE message_digest IS NOT NULL;

CREATE FUNCTION check_trigger_invocation_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.token_id, NEW.project_id, NEW.package_id, NEW.started_at, NEW.message_digest) IS DISTINCT FROM
       (OLD.id, OLD.token_id, OLD.project_id, OLD.package_id, OLD.started_at, OLD.message_digest) THEN
        RAISE check_violation USING CONSTRAINT = 'trigger_invocations_identity_immutable',
            MESSAGE = 'trigger invocation attribution is immutable';
    END IF;
    IF OLD.result <> 'started' AND
       (NEW.result, NEW.finished_at) IS DISTINCT FROM (OLD.result, OLD.finished_at) THEN
        RAISE check_violation USING CONSTRAINT = 'trigger_invocations_result_immutable',
            MESSAGE = 'trigger invocation outcome is final';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER trigger_invocations_check_update BEFORE UPDATE ON trigger_invocations
    FOR EACH ROW EXECUTE FUNCTION check_trigger_invocation_update();
