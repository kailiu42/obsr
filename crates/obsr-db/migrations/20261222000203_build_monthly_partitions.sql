SET LOCAL lock_timeout = '2s';

CREATE FUNCTION maintain_build_monthly_partitions(
    parent_table regclass, run_now boolean, retention interval
) RETURNS integer
LANGUAGE plpgsql
SET TimeZone = 'UTC'
SET lock_timeout = '2s'
AS $$
DECLARE
    this_month date := date_trunc('month', statement_timestamp())::date;
    retained_from timestamptz := date_trunc('month', statement_timestamp() - retention);
    parent_schema name;
    parent_name name;
    parent_sql text;
    default_sql text;
    lock_key bigint;
    missing date[];
    expired name[];
    has_default_rows boolean;
    month_start date;
    partition_name name;
BEGIN
    IF retention <= interval '0 seconds' THEN
        RAISE invalid_parameter_value USING MESSAGE = 'partition retention must be positive';
    END IF;

    SELECT n.nspname, c.relname INTO STRICT parent_schema, parent_name
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.oid = parent_table;
    parent_sql := format('%I.%I', parent_schema, parent_name);
    default_sql := format('%I.%I', parent_schema, parent_name || '_default');
    lock_key := hashtextextended('obsr:' || parent_name || ':partitions', 0);

    IF run_now THEN
        PERFORM pg_advisory_xact_lock(lock_key);
    ELSIF NOT pg_try_advisory_xact_lock(lock_key) THEN
        RETURN 0;
    END IF;

    -- Look for actual work without blocking ordinary access to the partitions.
    -- Recheck after locking before using the DEFAULT contents to plan DDL.
    FOR phase IN 1..2 LOOP
        IF phase = 2 THEN
            EXECUTE format('LOCK TABLE ONLY %s IN ACCESS EXCLUSIVE MODE', parent_sql);
            EXECUTE format('LOCK TABLE %s IN ACCESS EXCLUSIVE MODE', default_sql);
        END IF;

        EXECUTE format($months$
            WITH months AS (
                SELECT ($1 + n * interval '1 month')::date AS month_start
                FROM generate_series(0, 11) AS span(n)
                UNION
                SELECT DISTINCT date_trunc('month', finished_at)::date
                FROM %s
                WHERE $2 AND ($3 IS NULL OR finished_at >= $3)
            )
            SELECT array_agg(month_start ORDER BY month_start)
            FROM months
            WHERE NOT EXISTS (
                SELECT FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
                WHERE i.inhparent = $4 AND c.relname = $5 || '_' || to_char(month_start, 'YYYYMM')
            )
        $months$, default_sql)
        INTO missing USING this_month, phase = 2, retained_from, parent_table, parent_name;

        SELECT array_agg(c.relname) INTO expired
        FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = parent_table AND retained_from IS NOT NULL
          AND to_date(substring(c.relname FROM ('^' || parent_name || '_([0-9]{6})$')), 'YYYYMM')
                < retained_from::date;

        IF phase = 1 AND missing IS NULL AND expired IS NULL THEN
            EXECUTE format($default$
                SELECT EXISTS (
                    SELECT FROM %s WHERE $1 IS NULL OR finished_at >= $1
                )
            $default$, default_sql)
            INTO has_default_rows USING retained_from;
            IF NOT has_default_rows THEN
                EXIT;
            END IF;
        END IF;
    END LOOP;

    IF retained_from IS NOT NULL THEN
        EXECUTE format('DELETE FROM %s WHERE finished_at < $1', default_sql) USING retained_from;
    END IF;

    IF missing IS NOT NULL THEN
        EXECUTE format('ALTER TABLE %s DETACH PARTITION %s', parent_sql, default_sql);
        FOREACH month_start IN ARRAY missing LOOP
            partition_name := parent_name || '_' || to_char(month_start, 'YYYYMM');
            EXECUTE format(
                'CREATE TABLE %I.%I PARTITION OF %s FOR VALUES FROM (%L) TO (%L)',
                parent_schema, partition_name, parent_sql, month_start, month_start + interval '1 month'
            );
        END LOOP;
        EXECUTE format('INSERT INTO %s SELECT * FROM %s', parent_sql, default_sql);
        EXECUTE format('TRUNCATE TABLE %s', default_sql);
        EXECUTE format('ALTER TABLE %s ATTACH PARTITION %s DEFAULT', parent_sql, default_sql);
    END IF;

    IF expired IS NOT NULL THEN
        FOREACH partition_name IN ARRAY expired LOOP
            EXECUTE format('DROP TABLE %I.%I', parent_schema, partition_name);
        END LOOP;
    END IF;
    RETURN coalesce(cardinality(expired), 0);
END;
$$;

CREATE OR REPLACE FUNCTION build_job_history_maintain_partitions(run_now boolean, retention interval)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM maintain_build_monthly_partitions('build_job_history'::regclass, run_now, retention);
END;
$$;

CREATE FUNCTION build_resource_telemetry_maintain_partitions(retention_days integer DEFAULT 90)
RETURNS integer
LANGUAGE sql
AS $$
    SELECT maintain_build_monthly_partitions(
        'build_resource_telemetry'::regclass, retention_days IS NULL, make_interval(days => retention_days)
    );
$$;
