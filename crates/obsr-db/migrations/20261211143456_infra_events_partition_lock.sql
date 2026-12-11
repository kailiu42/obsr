SET LOCAL lock_timeout = '2s';

CREATE OR REPLACE FUNCTION events_maintain_partitions(run_now boolean)
RETURNS bigint
LANGUAGE plpgsql
SET TimeZone = 'UTC'
SET lock_timeout = '2s'
AS $$
DECLARE
    today date := statement_timestamp()::date;
    this_month date := date_trunc('month', statement_timestamp())::date;
    cutoff timestamptz := statement_timestamp() - interval '90 days';
    lock_key bigint := hashtextextended('obsr:events:partitions', 0);
    preflight boolean;
    event_schema name;
    event_namespace oid;
    missing_months date[];
    month_start date;
    partition_name name;
    default_rows bigint;
    slowest_tx_id xid8;
    slowest_id bigint;
    has_pending_events boolean;
BEGIN
    IF NOT run_now AND (SELECT last_run >= today FROM event_partition_maintenance) THEN
        RETURN NULL;
    END IF;

    IF run_now THEN
        PERFORM pg_advisory_xact_lock(lock_key);
    ELSIF NOT pg_try_advisory_xact_lock(lock_key) THEN
        RETURN NULL;
    END IF;

    -- Another instance may have finished after the first check.
    IF NOT run_now AND (SELECT last_run >= today FROM event_partition_maintenance) THEN
        RETURN NULL;
    END IF;

    <<maintenance_passes>>
    FOR phase IN 1..2 LOOP
        preflight := phase = 1;
        IF NOT preflight THEN
            -- Recheck everything under the parent and child locks. Under READ COMMITTED,
            -- statements below see any writers that finished while acquiring these locks.
            LOCK TABLE events IN ACCESS EXCLUSIVE MODE;
        END IF;

        SELECT n.nspname, n.oid INTO STRICT event_schema, event_namespace
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE c.oid = 'events'::regclass;

        WITH default_months AS (
            SELECT date_trunc('month', created_at)::date AS start_date, count(*) AS row_count
            FROM events_default
            WHERE NOT preflight
            GROUP BY 1
        ), months AS (
            SELECT start_date FROM default_months
            UNION
            SELECT (this_month + n * interval '1 month')::date
            FROM generate_series(0, 2) AS months_ahead(n)
        )
        SELECT (SELECT coalesce(sum(row_count), 0)::bigint FROM default_months),
               array_agg(start_date ORDER BY start_date)
        INTO default_rows, missing_months
        FROM months
        WHERE NOT EXISTS (
            SELECT 1
            FROM pg_inherits AS i
            JOIN pg_class AS c ON c.oid = i.inhrelid
            WHERE i.inhparent = 'events'::regclass
              AND c.relnamespace = event_namespace
              AND c.relname = 'events_' || to_char(start_date, 'YYYYMM')
        );

        IF preflight THEN
            -- An existence check is enough to decide whether to inspect DEFAULT under lock.
            IF missing_months IS NOT NULL OR EXISTS (SELECT FROM events_default) THEN
                CONTINUE maintenance_passes;
            END IF;
        ELSIF missing_months IS NOT NULL THEN
            ALTER TABLE events DETACH PARTITION events_default;
            FOREACH month_start IN ARRAY missing_months LOOP
                partition_name := 'events_' || to_char(month_start, 'YYYYMM');
                EXECUTE format(
                    'CREATE TABLE %I.%I PARTITION OF events FOR VALUES FROM (%L) TO (%L)',
                    event_schema, partition_name, month_start, month_start + interval '1 month'
                );
            END LOOP;

            IF default_rows > 0 THEN
                -- Re-route rows without assigning new sequence numbers or transaction IDs.
                INSERT INTO events (id, tx_id, created_at, kind, version, payload)
                SELECT id, tx_id, created_at, kind, version, payload FROM events_default;
                TRUNCATE TABLE events_default;
            END IF;
            ALTER TABLE events ATTACH PARTITION events_default DEFAULT;
        END IF;

        -- Existing cursors only move forward; an uncommitted advancement is not visible
        -- and therefore retains too much, never too little.
        SELECT last_tx_id, last_id INTO slowest_tx_id, slowest_id
        FROM event_consumers
        ORDER BY last_tx_id, last_id
        LIMIT 1;

        FOR partition_name IN
            SELECT c.relname
            FROM pg_inherits AS i
            JOIN pg_class AS c ON c.oid = i.inhrelid
            WHERE i.inhparent = 'events'::regclass AND c.relnamespace = event_namespace
              AND to_date(substring(c.relname FROM '^events_([0-9]{6})$'), 'YYYYMM')
                    + interval '1 month' <= cutoff
        LOOP
            EXECUTE format(
                'SELECT EXISTS (
                    SELECT FROM %I.%I WHERE $1 IS NULL OR (tx_id, id) > ($1, $2)
                )',
                event_schema, partition_name
            ) INTO has_pending_events USING slowest_tx_id, slowest_id;
            IF NOT has_pending_events THEN
                IF preflight THEN
                    CONTINUE maintenance_passes;
                END IF;
                EXECUTE format('DROP TABLE %I.%I', event_schema, partition_name);
            END IF;
        END LOOP;
        EXIT;
    END LOOP maintenance_passes;

    UPDATE event_partition_maintenance SET last_run = today;
    RETURN default_rows;
END;
$$;
