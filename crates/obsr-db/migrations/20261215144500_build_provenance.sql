SET LOCAL lock_timeout = '5s';

-- Jobs already queued at upgrade remain unbound. Names and source checksums
-- cannot identify a particular incarnation of a source package.
CREATE TABLE build_job_producers (
    job_id bigint PRIMARY KEY REFERENCES build_jobs (id) ON DELETE CASCADE,
    package_id bigint NOT NULL REFERENCES packages (id)
);

CREATE INDEX build_job_producers_package_idx ON build_job_producers (package_id);

-- Keep evidence after the result is replaced, the job is purged, or the
-- owning package is deleted. These values describe an immutable old file,
-- not the current catalog entry or any current authorization.
CREATE TABLE binary_provenance (
    binary_id bigint PRIMARY KEY CHECK (binary_id > 0),
    repository_id bigint NOT NULL CHECK (repository_id > 0),
    arch text COLLATE "C" NOT NULL,
    producer text COLLATE "C" NOT NULL,
    package_id bigint NOT NULL CHECK (package_id > 0),
    job_id bigint NOT NULL CHECK (job_id > 0),
    job_attempt integer NOT NULL CHECK (job_attempt > 0),
    sha256 text COLLATE "C" NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CHECK (size >= 0)
);
