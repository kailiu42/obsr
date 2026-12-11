SET LOCAL lock_timeout = '5s';

CREATE TABLE build_job_history (
    project_name text COLLATE "C" NOT NULL,
    repository_name text COLLATE "C" NOT NULL,
    arch text COLLATE "C" NOT NULL,
    package_name text COLLATE "C" NOT NULL,
    job_id bigint NOT NULL,
    attempt integer NOT NULL,
    rev text,
    srcmd5 text NOT NULL,
    verifymd5 text,
    versrel text COLLATE "C" NOT NULL,
    bcnt integer NOT NULL,
    reason text,
    ready_at timestamptz NOT NULL,
    started_at timestamptz,
    finished_at timestamptz NOT NULL,
    code text NOT NULL,
    worker_id text,
    host_arch text,
    CONSTRAINT build_job_history_pkey PRIMARY KEY (finished_at, job_id, attempt),
    CONSTRAINT build_job_history_attempt_check CHECK (attempt > 0),
    CONSTRAINT build_job_history_bcnt_check CHECK (bcnt >= 0)
) PARTITION BY RANGE (finished_at);

CREATE INDEX build_job_history_target_idx
    ON build_job_history (project_name, repository_name, arch, finished_at DESC, job_id DESC);

CREATE TABLE build_job_history_default PARTITION OF build_job_history DEFAULT;

CREATE TABLE build_history (
    repository_id bigint NOT NULL,
    arch text COLLATE "C" NOT NULL,
    package_name text COLLATE "C" NOT NULL,
    job_id bigint NOT NULL,
    attempt integer NOT NULL,
    versrel text COLLATE "C" NOT NULL,
    bcnt integer NOT NULL,
    srcmd5 text NOT NULL,
    rev text,
    finished_at timestamptz NOT NULL,
    duration_seconds bigint,
    CONSTRAINT build_history_pkey PRIMARY KEY (repository_id, arch, package_name, job_id, attempt),
    CONSTRAINT build_history_repo_fkey FOREIGN KEY (repository_id) REFERENCES repositories (id) ON DELETE CASCADE,
    CONSTRAINT build_history_arch_fkey FOREIGN KEY (arch) REFERENCES architectures (name),
    CONSTRAINT build_history_attempt_check CHECK (attempt > 0),
    CONSTRAINT build_history_bcnt_check CHECK (bcnt >= 0),
    CONSTRAINT build_history_duration_check CHECK (duration_seconds >= 0)
);

CREATE INDEX build_history_pkg_time_idx
    ON build_history (repository_id, arch, package_name, finished_at DESC, job_id DESC);
CREATE INDEX build_history_versrel_idx
    ON build_history (repository_id, arch, versrel, package_name, bcnt DESC);

CREATE FUNCTION build_job_history_maintain_partitions(run_now boolean, retention interval)
RETURNS void
LANGUAGE plpgsql
SET TimeZone = 'UTC'
SET lock_timeout = '2s'
AS $$
DECLARE
    this_month date := date_trunc('month', statement_timestamp())::date;
    cutoff timestamptz := statement_timestamp() - retention;
    lock_key bigint := hashtextextended('obsr:build_job_history:partitions', 0);
    history_schema name;
    missing date[];
    expired name[];
    month_start date;
    partition_name name;
BEGIN
    IF retention <= interval '0 seconds' THEN
        RAISE invalid_parameter_value USING MESSAGE = 'job history retention must be positive';
    END IF;

    IF run_now THEN
        PERFORM pg_advisory_xact_lock(lock_key);
    ELSIF NOT pg_try_advisory_xact_lock(lock_key) THEN
        RETURN;
    END IF;

    SELECT n.nspname INTO STRICT history_schema
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.oid = 'build_job_history'::regclass;

    -- Skip the exclusive lock when neither DDL nor DEFAULT repair is needed.
    FOR phase IN 1..2 LOOP
        IF phase = 2 THEN
            LOCK TABLE build_job_history IN ACCESS EXCLUSIVE MODE;
        END IF;

        WITH months AS (
            SELECT (this_month + n * interval '1 month')::date AS month_start
            FROM generate_series(0, 11) AS span(n)
            UNION
            SELECT DISTINCT date_trunc('month', h.finished_at)::date
            FROM build_job_history_default h
            WHERE phase = 2 AND (cutoff IS NULL OR
                  date_trunc('month', h.finished_at) + interval '1 month' > cutoff)
        )
        SELECT array_agg(months.month_start ORDER BY months.month_start) INTO missing
        FROM months
        WHERE NOT EXISTS (
            SELECT FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
            WHERE i.inhparent = 'build_job_history'::regclass
              AND c.relname = 'build_job_history_' || to_char(months.month_start, 'YYYYMM')
        );

        SELECT array_agg(c.relname) INTO expired
        FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'build_job_history'::regclass AND cutoff IS NOT NULL
          AND to_date(substring(c.relname FROM '^build_job_history_([0-9]{6})$'), 'YYYYMM')
                + interval '1 month' <= cutoff;

        IF phase = 1 AND missing IS NULL AND expired IS NULL
            AND NOT EXISTS (SELECT FROM build_job_history_default) THEN
            RETURN;
        END IF;
    END LOOP;

    IF cutoff IS NOT NULL THEN
        DELETE FROM build_job_history_default
        WHERE date_trunc('month', finished_at) + interval '1 month' <= cutoff;
    END IF;

    IF missing IS NOT NULL THEN
        ALTER TABLE build_job_history DETACH PARTITION build_job_history_default;
        FOREACH month_start IN ARRAY missing LOOP
            partition_name := 'build_job_history_' || to_char(month_start, 'YYYYMM');
            EXECUTE format(
                'CREATE TABLE %I.%I PARTITION OF build_job_history FOR VALUES FROM (%L) TO (%L)',
                history_schema, partition_name, month_start, month_start + interval '1 month'
            );
        END LOOP;
        INSERT INTO build_job_history SELECT * FROM build_job_history_default;
        TRUNCATE TABLE build_job_history_default;
        ALTER TABLE build_job_history ATTACH PARTITION build_job_history_default DEFAULT;
    END IF;

    IF expired IS NOT NULL THEN
        FOREACH partition_name IN ARRAY expired LOOP
            EXECUTE format('DROP TABLE %I.%I', history_schema, partition_name);
        END LOOP;
    END IF;
END;
$$;
