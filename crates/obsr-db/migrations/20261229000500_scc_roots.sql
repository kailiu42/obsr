SET LOCAL lock_timeout = '5s';

-- The sequence is deliberately nontransactional: a rolled-back registration
-- may invalidate a scan. With CACHE 1, last_value never trails a value handed
-- to a registering transaction while the server is running.
CREATE SEQUENCE scc_root_epoch AS bigint MINVALUE 0 START WITH 0 CACHE 1;

CREATE TABLE scc_root_pin (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    is_prepare boolean NOT NULL,
    -- A reader of a repository view must outlive repository deletion.
    -- Deliberately no FK to the view pin; release_pin deletes both.
    view_pin_id bigint UNIQUE CHECK (view_pin_id IS NULL OR NOT is_prepare),
    artifact_key text COLLATE "C" NOT NULL CHECK (artifact_key <> ''),
    artifact_sha256 text COLLATE "C" NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
    artifact_size_bytes bigint NOT NULL CHECK (artifact_size_bytes >= 0)
);

CREATE INDEX scc_root_pending_prepare_idx ON scc_root_pin (id) WHERE is_prepare;
CREATE INDEX scc_root_evidence_idx ON binary_interface_evidence (binary_identity, algorithm)
    WHERE evidence_key IS NOT NULL;

-- A committed permit outlives the connection and process. Only its exact
-- identity can clear it, after storage-side reconciliation if necessary.
CREATE TABLE scc_root_sweep (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    id bigint GENERATED ALWAYS AS IDENTITY,
    max_objects bigint NOT NULL CHECK (max_objects BETWEEN 1 AND 4294967295)
);

CREATE FUNCTION scc_register_root() RETURNS trigger LANGUAGE plpgsql VOLATILE AS $$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE feature_not_supported USING
            MESSAGE = 'SCC root registration requires READ COMMITTED';
    END IF;

    -- Registration can run after writer/job/row locks have been acquired.
    -- Never wait for a sweep, and never acquire a common row lock here.
    IF NOT pg_try_advisory_xact_lock_shared(hashtextextended('obsr:scc:root-admission', 0)) THEN
        RAISE lock_not_available USING
            MESSAGE = 'SCC root admission is busy';
    END IF;

    -- A separate query in this VOLATILE trigger uses a fresh READ COMMITTED
    -- snapshot after taking the shared lock, even if INSERT itself began
    -- before a sweep permit committed.
    IF EXISTS (SELECT FROM scc_root_sweep) THEN
        RAISE lock_not_available USING
            MESSAGE = 'SCC root admission is blocked by a sweep permit';
    END IF;

    PERFORM nextval('scc_root_epoch');
    RETURN NULL;
END
$$;

-- The regular writer APIs insert immutable rows or replay with DO NOTHING;
-- AFTER avoids treating the latter as a new registration. Guard UPDATE too:
-- moving a primary key can change pagination even if the reference is equal.
CREATE TRIGGER scc_repo_view_root AFTER INSERT OR UPDATE ON repo_view
    FOR EACH ROW EXECUTE FUNCTION scc_register_root();
CREATE TRIGGER scc_actual_root AFTER INSERT OR UPDATE ON scc_job_input
    FOR EACH ROW EXECUTE FUNCTION scc_register_root();
CREATE TRIGGER scc_suppression_root AFTER INSERT OR UPDATE ON scc_suppression
    FOR EACH ROW EXECUTE FUNCTION scc_register_root();
CREATE TRIGGER scc_evidence_root AFTER INSERT OR UPDATE ON binary_interface_evidence
    FOR EACH ROW WHEN (NEW.evidence_key IS NOT NULL) EXECUTE FUNCTION scc_register_root();
CREATE TRIGGER scc_pin_root AFTER INSERT OR UPDATE ON scc_root_pin
    FOR EACH ROW EXECUTE FUNCTION scc_register_root();

CREATE FUNCTION scc_pin_reader_view() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO scc_root_pin
        (is_prepare, view_pin_id, artifact_key, artifact_sha256, artifact_size_bytes)
    SELECT false, NEW.id, manifest_key, manifest_sha256, manifest_size_bytes
    FROM repo_view
    WHERE (repository_id, arch, revision) = (NEW.repository_id, NEW.arch, NEW.revision);
    RETURN NULL;
END
$$;

CREATE TRIGGER scc_independent_view_reader AFTER INSERT ON repo_view_pin
    FOR EACH ROW WHEN (NEW.kind = 'reader') EXECUTE FUNCTION scc_pin_reader_view();

INSERT INTO scc_root_pin
    (is_prepare, view_pin_id, artifact_key, artifact_sha256, artifact_size_bytes)
SELECT false, p.id, v.manifest_key, v.manifest_sha256, v.manifest_size_bytes
FROM repo_view_pin p JOIN repo_view v USING (repository_id, arch, revision)
WHERE p.kind = 'reader';
