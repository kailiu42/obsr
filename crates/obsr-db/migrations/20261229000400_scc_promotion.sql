SET LOCAL lock_timeout = '5s';

-- Old successful slots have no reliable record of whether they produced
-- files. Leave them unverified rather than inferring anything from job names.
ALTER TABLE scc_slot ADD COLUMN promotion_no_files boolean NOT NULL DEFAULT false
    CHECK (NOT promotion_no_files OR outcome IS NOT DISTINCT FROM 'succeeded');

CREATE TABLE scc_private_receipt (
    job_id bigint PRIMARY KEY REFERENCES scc_slot (job_id) ON DELETE CASCADE,
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    generation bigint NOT NULL,
    member text COLLATE "C" NOT NULL,
    attempt integer NOT NULL CHECK (attempt > 0),
    -- An incarnation, not a reference to a live source package.
    package_id bigint NOT NULL CHECK (package_id > 0),
    origin_run_id bigint NOT NULL,
    -- Transfer only along an exact component rebase, never across regrouping.
    authorized_run_id bigint NOT NULL,
    -- Historical evidence, not a repository view retention root.
    candidate_revision bigint NOT NULL CHECK (candidate_revision > 0),
    FOREIGN KEY (repository_id, arch, generation, origin_run_id)
        REFERENCES scc_run (repository_id, arch, generation, id) ON DELETE CASCADE,
    FOREIGN KEY (repository_id, arch, generation, authorized_run_id)
        REFERENCES scc_run (repository_id, arch, generation, id) ON DELETE CASCADE
);

CREATE INDEX scc_private_receipt_origin ON scc_private_receipt (origin_run_id);
CREATE INDEX scc_private_receipt_authorized ON scc_private_receipt (authorized_run_id);

CREATE TABLE scc_private_receipt_file (
    job_id bigint NOT NULL REFERENCES scc_private_receipt (job_id) ON DELETE CASCADE,
    filename text COLLATE "C" NOT NULL,
    sha256 text COLLATE "C" NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CHECK (size >= 0),
    PRIMARY KEY (job_id, filename)
);
