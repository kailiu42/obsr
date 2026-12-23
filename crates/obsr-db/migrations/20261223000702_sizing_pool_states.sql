SET LOCAL lock_timeout = '2s';

CREATE TABLE sizing_pool_states (
    pool text COLLATE "C" PRIMARY KEY,
    enforced_since timestamptz NOT NULL DEFAULT statement_timestamp(),
    suspended_at timestamptz,
    first_attempts bigint,
    oom_attempts bigint
);

ALTER TABLE sizing_pool_states
    ADD CONSTRAINT sizing_pool_states_suspension_check CHECK (
        (suspended_at IS NULL AND first_attempts IS NULL AND oom_attempts IS NULL)
        OR (suspended_at IS NOT NULL AND first_attempts IS NOT NULL AND oom_attempts IS NOT NULL
            AND 0 < oom_attempts AND oom_attempts <= first_attempts)
    ) NOT VALID;

ALTER TABLE sizing_pool_states VALIDATE CONSTRAINT sizing_pool_states_suspension_check;

CREATE INDEX build_resource_telemetry_sizing_pool_health_idx
    ON build_resource_telemetry (worker_pool, finished_at) INCLUDE (failure_class)
    WHERE sizing_mode = 'enforce' AND attempt = 1 AND outcome <> 'badhost';
