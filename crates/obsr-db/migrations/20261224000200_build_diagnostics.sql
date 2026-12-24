SET LOCAL lock_timeout = '2s';

-- Zero identifies an unchanged pre-migration row; mutations get a new
-- generation even if a target has since been deleted and recreated.
CREATE SEQUENCE prpa_decision_generation_seq AS bigint;
ALTER TABLE prpa_state ADD COLUMN decision_generation bigint NOT NULL DEFAULT 0;
ALTER TABLE prpa_state ALTER COLUMN decision_generation SET DEFAULT nextval('prpa_decision_generation_seq');
ALTER SEQUENCE prpa_decision_generation_seq OWNED BY prpa_state.decision_generation;

CREATE TABLE scheduler_decisions (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    package_name text COLLATE "C" NOT NULL,
    rev bigint NOT NULL CHECK (rev >= 0),
    input_version text COLLATE "C" NOT NULL CHECK (input_version ~ '^[0-9a-f]{64}$'),
    epoch bigint NOT NULL CHECK (epoch > 0),
    code text NOT NULL,
    observed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    reasons json NOT NULL CHECK (octet_length(reasons::text) <= 16384 AND json_array_length(reasons) <= 64),
    truncated boolean NOT NULL,
    job_id bigint CHECK (job_id > 0),
    job_attempt integer CHECK (job_attempt >= 0),
    CHECK ((job_id IS NULL) = (job_attempt IS NULL)),
    PRIMARY KEY (repository_id, arch, package_name),
    FOREIGN KEY (repository_id, arch) REFERENCES prpa_state ON DELETE CASCADE,
    FOREIGN KEY (repository_id, arch) REFERENCES repository_architectures ON DELETE CASCADE
);

CREATE INDEX scheduler_decisions_expiry ON scheduler_decisions
    (expires_at, repository_id, arch, package_name);

-- Keep invalidation and generation changes atomic even for an older scheduler
-- binary that still writes the snapshot during a rolling upgrade.
CREATE FUNCTION prpa_invalidate_decisions() RETURNS trigger
LANGUAGE plpgsql
SET search_path FROM CURRENT
AS $$
BEGIN
    NEW.decision_generation := nextval('prpa_decision_generation_seq');
    DELETE FROM scheduler_decisions
        WHERE repository_id = OLD.repository_id AND arch = OLD.arch;
    RETURN NEW;
END
$$;

CREATE TRIGGER prpa_invalidate_decisions
BEFORE UPDATE ON prpa_state
FOR EACH ROW EXECUTE FUNCTION prpa_invalidate_decisions();
