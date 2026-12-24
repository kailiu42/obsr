SET LOCAL lock_timeout = '5s';

CREATE TABLE build_pesign_bindings (
    job_id bigint NOT NULL REFERENCES build_jobs (id) ON DELETE CASCADE,
    attempt integer NOT NULL CHECK (attempt > 0),
    key_id bigint NOT NULL CHECK (key_id > 0),
    fingerprint text COLLATE "C" NOT NULL CHECK (fingerprint ~ '^([0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$'),
    cert_der_sha256 bytea NOT NULL CHECK (octet_length(cert_der_sha256) = 32),
    PRIMARY KEY (job_id, attempt)
);

CREATE TABLE build_followups (
    job_id bigint NOT NULL REFERENCES build_jobs (id) ON DELETE CASCADE,
    source_attempt integer NOT NULL,
    source_task_id bigint NOT NULL UNIQUE REFERENCES sign_tasks (id) ON DELETE CASCADE,
    source_claim_attempt integer NOT NULL CHECK (source_claim_attempt > 0),
    step integer NOT NULL DEFAULT 1 CHECK (step = 1),
    recipe text NOT NULL DEFAULT 'pesign-repackage.spec' CHECK (recipe = 'pesign-repackage.spec'),
    manifest jsonb NOT NULL CHECK (jsonb_typeof(manifest) = 'object' AND manifest @> '{"version":1}'),
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'terminal')),
    PRIMARY KEY (job_id, step),
    FOREIGN KEY (job_id, source_attempt) REFERENCES build_pesign_bindings (job_id, attempt) ON DELETE CASCADE
);

-- In-flight readers outlive a hard delete of their job or project.
CREATE TABLE build_followup_readers (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id bigint NOT NULL,
    source_attempt integer NOT NULL CHECK (source_attempt > 0),
    expires_at timestamptz NOT NULL
);
CREATE INDEX build_followup_readers_source_idx
    ON build_followup_readers (job_id, source_attempt, expires_at);
CREATE INDEX build_followup_readers_expiry_idx ON build_followup_readers (expires_at);

-- Certificate parsing, lifetime and public-key matching belong to the caller.
-- Hash the exact stored PEM payload here so replacing it under the same key ID
-- cannot authorize work bound to an earlier certificate.
CREATE FUNCTION pesign_cert_der_sha256(pem text) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE STRICT AS $$
DECLARE
    payload text;
BEGIN
    payload := substring(btrim(pem, E' \t\r\n')
        FROM '^-----BEGIN CERTIFICATE-----[[:space:]]+([A-Za-z0-9+/=[:space:]]+)-----END CERTIFICATE-----$');
    IF payload IS NULL OR payload !~ '[A-Za-z0-9+/]' THEN
        RETURN NULL;
    END IF;
    RETURN sha256(decode(payload, 'base64'));
EXCEPTION WHEN invalid_parameter_value THEN
    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION check_build_jobs_transition() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    key_expires_at timestamptz;
BEGIN
    IF NEW.attempt < OLD.attempt
        OR (NEW.lease_id IS NOT NULL AND OLD.lease_id IS NOT NULL AND NEW.lease_id < OLD.lease_id)
        OR (NEW.state <> OLD.state AND NOT CASE OLD.state
            WHEN 'scheduled' THEN NEW.state IN ('dispatched', 'cancelled', 'failed')
            WHEN 'dispatched' THEN NEW.state IN ('building', 'scheduled', 'signing', 'finished', 'cancelled')
            WHEN 'building' THEN NEW.state IN ('scheduled', 'signing', 'finished', 'cancelled')
            WHEN 'signing' THEN NEW.state IN ('finished', 'cancelled')
                OR (NEW.state = 'scheduled' AND OLD.result = 'succeeded'
                    AND OLD.cancel_requested_at IS NULL AND NEW.attempt = OLD.attempt
                    AND NEW.max_attempts::bigint = OLD.max_attempts::bigint + 1
                    AND NEW.committed_lease_id IS NULL AND EXISTS (
                        SELECT FROM build_followups f JOIN sign_tasks t ON t.id = f.source_task_id
                        JOIN build_pesign_bindings b ON (b.job_id, b.attempt) = (f.job_id, f.source_attempt)
                        WHERE f.job_id = OLD.id AND f.source_attempt = OLD.attempt AND f.state = 'active'
                          AND t.job_id = OLD.id AND t.job_attempt = OLD.attempt
                          AND t.attempt = f.source_claim_attempt AND t.state = 'succeeded'
                          AND t.key_fingerprint = b.fingerprint AND t.signed_outputs IS NULL
                    ))
            WHEN 'finished' THEN NEW.state IN ('done', 'cancelled', 'failed')
            ELSE false
        END)
    THEN
        RAISE check_violation USING CONSTRAINT = 'build_jobs_transition',
            MESSAGE = 'invalid build job transition';
    END IF;

    IF OLD.state IN ('dispatched', 'building')
        AND NEW.state IN ('dispatched', 'building')
        AND NEW.attempt = OLD.attempt
        AND build_cancel_rank(NEW.cancel_mode) < build_cancel_rank(OLD.cancel_mode)
    THEN
        RAISE check_violation USING CONSTRAINT = 'build_jobs_cancel_monotonic',
            MESSAGE = 'build job cancellation cannot be downgraded';
    END IF;

    IF NEW.state = 'finished' AND OLD.state <> 'finished' AND NEW.result <> 'failed' THEN
        IF OLD.state = 'signing' AND NEW.result = 'succeeded' AND EXISTS (
            SELECT FROM jsonb_array_elements(NEW.manifest) AS file
            WHERE file->>'name' ~ '[.]rsasign([.]sig)?$'
        ) THEN
            RAISE check_violation USING CONSTRAINT = 'build_jobs_pesign_publication',
                MESSAGE = 'pesign intermediates cannot be imported as successful output';
        END IF;

        IF EXISTS (SELECT FROM build_followups WHERE job_id = OLD.id) THEN
            IF NEW.result <> 'succeeded' OR OLD.state <> 'signing' OR NOT EXISTS (
                SELECT FROM jsonb_array_elements(NEW.manifest) AS file WHERE file->>'name' LIKE '%.rpm'
            ) OR EXISTS (
                SELECT FROM jsonb_array_elements(NEW.manifest) AS file
                WHERE file->>'name' ~ '(^|/)pesign-repackage[.]spec$'
            ) THEN
                RAISE check_violation USING CONSTRAINT = 'build_jobs_pesign_publication',
                    MESSAGE = 'expected signed final RPMs from a later attempt';
            END IF;

            -- Keep key updates serialized through the final successful settlement.
            SELECT k.expires_at INTO key_expires_at FROM build_followups f
                JOIN build_pesign_bindings b ON (b.job_id, b.attempt) = (f.job_id, f.source_attempt)
                JOIN repositories r ON r.id = OLD.repository_id
                JOIN projects p ON p.id = r.project_id
                JOIN signing_keys k ON k.id = b.key_id AND k.project_id = p.id
                JOIN sign_tasks t ON t.job_id = OLD.id AND t.job_attempt = OLD.attempt
                WHERE f.job_id = OLD.id AND f.state = 'active' AND f.source_attempt < OLD.attempt
                  AND p.deleted_at IS NULL
                  AND t.state = 'succeeded' AND t.key_fingerprint = b.fingerprint
                  AND k.algorithm = 'RSA' AND k.fingerprint = b.fingerprint AND k.retired_at IS NULL
                  AND pesign_cert_der_sha256(k.ssl_certificate) = b.cert_der_sha256
                FOR SHARE OF k;
            IF NOT FOUND OR key_expires_at <= clock_timestamp() THEN
                RAISE check_violation USING CONSTRAINT = 'build_jobs_pesign_publication',
                    MESSAGE = 'final RPM signing key or certificate no longer matches the binding';
            END IF;
        END IF;
    END IF;

    IF NEW.state <> OLD.state AND NEW.state IN ('done', 'cancelled', 'failed') THEN
        UPDATE build_followups SET state = 'terminal' WHERE job_id = OLD.id AND state = 'active';
    END IF;
    RETURN NEW;
END
$$;
