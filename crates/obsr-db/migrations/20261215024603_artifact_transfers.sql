SET LOCAL lock_timeout = '5s';

-- Immutable plans and completed receipts are history, not references to
-- mutable build results. Re-resolve the recorded IDs under locks at commit.
CREATE TABLE artifact_transfers (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    operation_key bytea NOT NULL CHECK (octet_length(operation_key) = 32),
    kind text NOT NULL CHECK (kind IN ('aggregate', 'release')),
    source_package_id bigint NOT NULL CHECK (source_package_id > 0),
    source_revision_id bigint NOT NULL CHECK (source_revision_id > 0),
    plan jsonb NOT NULL CHECK (jsonb_typeof(plan) = 'object'),
    state text NOT NULL DEFAULT 'preparing'
        CHECK (state IN ('preparing','verified','committed','aborted')),
    attempt bigint NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    owner text CHECK (owner <> ''),
    lease_until timestamptz,
    verified_attempt bigint,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz,
    CHECK ((owner IS NULL) = (lease_until IS NULL)),
    CHECK ((state IN ('committed','aborted')) = (finished_at IS NOT NULL)),
    CHECK ((attempt > 0 AND finished_at IS NULL) = (owner IS NOT NULL)),
    CHECK (verified_attempt IS NULL OR verified_attempt BETWEEN 1 AND attempt),
    CHECK (state NOT IN ('verified','committed') OR verified_attempt IS NOT NULL),
    CHECK (state <> 'committed' OR verified_attempt = attempt)
);
-- Aborting frees the logical key for a new plan, never for a second success.
CREATE UNIQUE INDEX artifact_transfers_operation ON artifact_transfers (operation_key)
    WHERE state <> 'aborted';
CREATE INDEX artifact_transfers_pending ON artifact_transfers (lease_until NULLS FIRST, id)
    WHERE finished_at IS NULL;
CREATE INDEX artifact_transfers_released ON artifact_transfers (source_package_id, id)
    WHERE kind = 'release' AND state = 'committed';

CREATE TABLE artifact_transfer_targets (
    transfer_id bigint NOT NULL REFERENCES artifact_transfers (id),
    position integer NOT NULL CHECK (position >= 0),
    repository_id bigint NOT NULL CHECK (repository_id > 0),
    arch text COLLATE "C" NOT NULL,
    producer text COLLATE "C" NOT NULL,
    expected_generation bigint NOT NULL CHECK (expected_generation >= 0),
    expected_head_id bigint,
    receipt jsonb,
    package_id bigint,
    revision_id bigint,
    generation bigint,
    files jsonb,
    PRIMARY KEY (transfer_id, position),
    UNIQUE (transfer_id, repository_id, arch, producer),
    CHECK (num_nonnulls(package_id, revision_id, generation, files) IN (0, 4)),
    CHECK (files IS NULL OR (receipt IS NOT NULL AND generation > expected_generation
                             AND jsonb_array_length(files) > 0))
);
CREATE INDEX artifact_transfer_targets_origin
    ON artifact_transfer_targets (repository_id, arch, producer, package_id, revision_id)
    WHERE files IS NOT NULL;
