SET LOCAL lock_timeout = '2s';

-- Create the views beside the application tables on the migration search_path.
CREATE SCHEMA obsr_dev_diagnostics;

-- Bind the application tables on the migration search_path; do not assume public.
-- Views check access to referenced relations as their owner, but PostgreSQL's
-- statistics functions still apply the querying role's visibility rules.
CREATE VIEW obsr_dev_diagnostics.activity WITH (security_barrier = true) AS
SELECT state, wait_type, duration_bucket, count(*) AS session_count
FROM (
    SELECT CASE
               WHEN state IN ('active', 'idle', 'idle in transaction',
                              'idle in transaction (aborted)', 'fastpath function call',
                              'disabled') THEN state
               ELSE 'unknown'
           END AS state,
           CASE
               WHEN state IS NULL OR state = 'disabled' THEN 'unknown'
               WHEN wait_event_type IS NULL THEN 'none'
               WHEN wait_event_type IN ('Activity', 'BufferPin', 'Client', 'Extension',
                                        'InjectionPoint', 'IO', 'IPC', 'Lock', 'LWLock',
                                        'Timeout') THEN wait_event_type
               ELSE 'other'
           END AS wait_type,
           CASE
               WHEN state IS NULL OR state = 'disabled' OR state_change IS NULL THEN 'unknown'
               WHEN statement_timestamp() - state_change < interval '1 second' THEN '<1s'
               WHEN statement_timestamp() - state_change < interval '10 seconds' THEN '1-10s'
               WHEN statement_timestamp() - state_change < interval '1 minute' THEN '10-60s'
               ELSE '>=60s'
           END AS duration_bucket
    FROM pg_catalog.pg_stat_activity
    WHERE datid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
) AS buckets
GROUP BY state, wait_type, duration_bucket;

CREATE VIEW obsr_dev_diagnostics.locks WITH (security_barrier = true) AS
SELECT mode, granted, count(*) AS lock_count
FROM pg_catalog.pg_locks
-- NULL means the lock has no database identifier; 0 denotes a shared object.
-- In neither case can a lock be attributed to the current database.
WHERE database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
GROUP BY mode, granted;

CREATE VIEW obsr_dev_diagnostics.backlog WITH (security_barrier = true) AS
WITH cursors AS (
    SELECT last_tx_id, last_id, count(*) AS consumer_count
    FROM event_consumers
    GROUP BY last_tx_id, last_id
), pending AS (
    SELECT (SELECT count(*) FROM events AS e
            WHERE (e.tx_id, e.id) > (c.last_tx_id, c.last_id)) AS pending_events,
           c.consumer_count
    FROM cursors AS c
)
SELECT state AS job_state, NULL::bigint AS pending_events, count(*) AS bucket_count
FROM build_jobs
GROUP BY state
UNION ALL
SELECT NULL, pending_events, sum(consumer_count)::bigint
FROM pending
GROUP BY pending_events;

-- Opt-in only, even if the migrating role has customized default ACLs.
-- Strip non-owner grants on the new views, not on schemas or existing objects.
-- Strip non-owner grants only on the new diagnostic schema and its views.
DO $$
DECLARE
    entry record;
BEGIN
    FOR entry IN
        WITH objects AS (
            SELECT 'SCHEMA' AS kind, quote_ident(nspname) AS name, nspowner AS owner, nspacl AS acl
            FROM pg_catalog.pg_namespace WHERE nspname = 'obsr_dev_diagnostics'
            UNION ALL
            SELECT 'TABLE', format('%I.%I', n.nspname, c.relname), c.relowner, c.relacl
            FROM pg_catalog.pg_class AS c
            JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
            WHERE n.nspname = 'obsr_dev_diagnostics'
        )
        SELECT DISTINCT o.kind, o.name,
               CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(r.rolname) END AS grantee
        FROM objects AS o
        CROSS JOIN LATERAL pg_catalog.aclexplode(o.acl) AS acl
        LEFT JOIN pg_catalog.pg_roles AS r ON r.oid = acl.grantee
        WHERE acl.grantee <> o.owner
    LOOP
        EXECUTE format('REVOKE ALL PRIVILEGES ON %s %s FROM %s', entry.kind, entry.name, entry.grantee);
    END LOOP;
END
$$;
