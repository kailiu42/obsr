SET LOCAL lock_timeout = '5s';

-- Repository metadata replaces architecture rows in place. Reference the
-- durable repository and architecture identities, not that assignment row.
CREATE TABLE repo_view (
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    arch text COLLATE "C" NOT NULL REFERENCES architectures (name),
    revision bigint GENERATED ALWAYS AS IDENTITY,
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('ordinary', 'candidate')),
    -- An optimistic concurrency token, not a retention reference.
    base_revision bigint CHECK (base_revision > 0 AND base_revision < revision),
    manifest_key text COLLATE "C" NOT NULL CHECK (manifest_key <> ''),
    manifest_sha256 text COLLATE "C" NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    manifest_size_bytes bigint NOT NULL CHECK (manifest_size_bytes >= 0),
    PRIMARY KEY (repository_id, arch, revision)
);

CREATE TABLE repo_stable_view (
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    arch text COLLATE "C" NOT NULL,
    revision bigint NOT NULL,
    PRIMARY KEY (repository_id, arch),
    FOREIGN KEY (repository_id, arch, revision)
        REFERENCES repo_view (repository_id, arch, revision)
);

CREATE TABLE repo_view_pin (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository_id bigint NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
    arch text COLLATE "C" NOT NULL,
    revision bigint NOT NULL,
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('reader', 'rollback')),
    FOREIGN KEY (repository_id, arch, revision)
        REFERENCES repo_view (repository_id, arch, revision)
);

CREATE INDEX repo_view_pin_revision_idx ON repo_view_pin (repository_id, arch, revision);

CREATE TABLE binary_interface_evidence (
    binary_identity text COLLATE "C" NOT NULL CHECK (binary_identity ~ '^[0-9a-f]{64}$'),
    algorithm text COLLATE "C" NOT NULL CHECK (algorithm ~ '[^[:space:]]'),
    status text COLLATE "C" NOT NULL CHECK (status IN ('verified', 'unsupported', 'failed')),
    digest text COLLATE "C" CHECK (digest ~ '^[0-9a-f]{64}$'),
    evidence_key text COLLATE "C" CHECK (evidence_key <> ''),
    evidence_sha256 text COLLATE "C" CHECK (evidence_sha256 ~ '^[0-9a-f]{64}$'),
    evidence_size_bytes bigint CHECK (evidence_size_bytes >= 0),
    PRIMARY KEY (binary_identity, algorithm),
    CHECK (num_nonnulls(evidence_key, evidence_sha256, evidence_size_bytes) IN (0, 3)),
    CHECK ((status = 'verified') = (digest IS NOT NULL)),
    CHECK (status <> 'verified' OR evidence_key IS NOT NULL)
);
