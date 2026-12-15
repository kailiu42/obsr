SET LOCAL lock_timeout = '5s';

-- Source service retries and terminal states must be written together with the
-- corresponding source service run, never through the generic failure path.
CREATE OR REPLACE FUNCTION obsr_task_settle_failure(
    p_task tasks, p_error text, p_retry boolean, p_now timestamptz
)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    next_state text := 'failed';
    next_run_at timestamptz := p_task.run_at;
BEGIN
    IF p_retry AND p_task.attempt < p_task.max_attempts THEN
        IF p_task.unique_key IS NOT NULL AND EXISTS (
            SELECT 1 FROM tasks AS t
            WHERE t.queue = p_task.queue AND t.unique_key = p_task.unique_key AND t.state = 'pending'
        ) THEN
            next_state := 'cancelled';
            p_error := 'superseded';
        ELSE
            next_state := 'pending';
            -- The base (5s) reaches the 1h cap by exponent 10; bound the exponent first.
            next_run_at := p_now + make_interval(secs =>
                least(3600.0, 5.0 * power(2.0, least(p_task.attempt - 1, 10))) * (0.5 + random() / 2));
        END IF;
    END IF;

    UPDATE tasks AS t
    SET state = next_state, run_at = next_run_at, last_error = p_error,
        lease_owner = NULL, lease_expires_at = NULL, updated_at = p_now,
        finished_at = CASE WHEN next_state <> 'pending' THEN p_now END
    WHERE t.id = p_task.id AND t.queue <> 'source.service.v1';
    RETURN CASE WHEN FOUND THEN next_state END;
END;
$$;

CREATE OR REPLACE FUNCTION obsr_task_fail(p_id bigint, p_attempt integer, p_error text, p_retry boolean)
RETURNS TABLE (queue text, kind text, state text) LANGUAGE plpgsql AS $$
DECLARE
    task tasks;
    settled_at timestamptz;
BEGIN
    SELECT t.* INTO task FROM tasks AS t
    WHERE t.id = p_id AND t.attempt = p_attempt AND t.state = 'running'
        AND t.lease_expires_at > now() AND t.queue <> 'source.service.v1'
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    IF p_retry AND task.attempt < task.max_attempts AND task.unique_key IS NOT NULL THEN
        PERFORM obsr_task_lock_pending_key(task.queue, task.unique_key, true);
    END IF;
    -- Waiting for a lock must not let a worker settle a lease that has since expired.
    settled_at := clock_timestamp();
    IF task.lease_expires_at <= settled_at THEN
        RETURN;
    END IF;

    queue := task.queue;
    kind := task.kind;
    state := obsr_task_settle_failure(task, p_error, p_retry, settled_at);
    RETURN NEXT;
END;
$$;

CREATE OR REPLACE FUNCTION obsr_task_reap_expired(p_limit bigint)
RETURNS TABLE (queue text, kind text, state text) LANGUAGE plpgsql AS $$
DECLARE
    task tasks;
BEGIN
    FOR task IN
        SELECT t.* FROM tasks AS t
        WHERE t.state = 'running' AND t.lease_expires_at <= now()
            AND t.queue <> 'source.service.v1'
        ORDER BY t.lease_expires_at, t.id LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    LOOP
        -- A batch may touch keys in any order. Never wait for a key already held
        -- by a producer, a failing worker, or another reaper; try again next sweep.
        IF task.attempt < task.max_attempts AND task.unique_key IS NOT NULL
            AND NOT obsr_task_lock_pending_key(task.queue, task.unique_key, false)
        THEN
            CONTINUE;
        END IF;

        queue := task.queue;
        kind := task.kind;
        state := obsr_task_settle_failure(task, 'lease expired', true, now());
        RETURN NEXT;
    END LOOP;
END;
$$;
