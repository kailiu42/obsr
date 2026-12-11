SET LOCAL lock_timeout = '5s';

CREATE TABLE tasks (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    queue text NOT NULL,
    kind text NOT NULL,
    payload jsonb NOT NULL,
    state text NOT NULL CHECK (state IN ('pending', 'running', 'succeeded', 'failed', 'cancelled')),
    priority smallint NOT NULL DEFAULT 0,
    run_at timestamptz NOT NULL DEFAULT now(),
    attempt integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 10 CHECK (max_attempts > 0),
    lease_owner text,
    lease_expires_at timestamptz,
    unique_key text,
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    CHECK (attempt BETWEEN 0 AND max_attempts),
    CHECK (state <> 'running' OR attempt > 0),
    CHECK ((state = 'running') = (lease_owner IS NOT NULL)),
    CHECK ((state = 'running') = (lease_expires_at IS NOT NULL)),
    CHECK ((state IN ('succeeded', 'failed', 'cancelled')) = (finished_at IS NOT NULL))
);

CREATE INDEX tasks_ready ON tasks (queue, priority DESC, run_at, id) WHERE state = 'pending';
CREATE UNIQUE INDEX tasks_pending_unique ON tasks (queue, unique_key)
    WHERE state = 'pending' AND unique_key IS NOT NULL;
CREATE INDEX tasks_expiring ON tasks (lease_expires_at, id) WHERE state = 'running';
CREATE INDEX tasks_finished ON tasks (finished_at) WHERE state IN ('succeeded', 'failed', 'cancelled');

-- Writers that add a pending key serialize by (queue, unique_key); claims only remove keys.
-- Use PostgreSQL's separate two-int advisory lock space for these internal locks.
CREATE FUNCTION obsr_task_lock_pending_key(p_queue text, p_key text, p_wait boolean)
RETURNS boolean LANGUAGE plpgsql STRICT AS $$
DECLARE
    lock_namespace CONSTANT integer := hashtext('obsr:tasks:pending');
    lock_key CONSTANT integer := hashtext(jsonb_build_array(p_queue, p_key)::text);
BEGIN
    IF p_wait THEN
        PERFORM pg_advisory_xact_lock(lock_namespace, lock_key);
        RETURN true;
    END IF;
    RETURN pg_try_advisory_xact_lock(lock_namespace, lock_key);
END;
$$;

CREATE FUNCTION obsr_task_enqueue(
    p_queue text, p_kind text, p_payload jsonb, p_priority smallint,
    p_run_at timestamptz, p_max_attempts integer, p_key text
)
RETURNS TABLE (id bigint, inserted boolean) LANGUAGE plpgsql AS $$
BEGIN
    IF p_key IS NOT NULL THEN
        PERFORM obsr_task_lock_pending_key(p_queue, p_key, true);
    END IF;

    LOOP
        INSERT INTO tasks AS t (queue, kind, payload, state, priority, run_at, max_attempts, unique_key)
        VALUES (p_queue, p_kind, p_payload, 'pending', p_priority, coalesce(p_run_at, now()), p_max_attempts, p_key)
        ON CONFLICT (queue, unique_key) WHERE state = 'pending' AND unique_key IS NOT NULL DO NOTHING
        RETURNING t.id INTO id;
        IF FOUND THEN
            inserted := true;
            RETURN NEXT;
            RETURN;
        END IF;

        -- A concurrent claim can remove the conflicting row from the pending set
        -- before this statement's fresh snapshot. In that case, try inserting again.
        SELECT t.id INTO id FROM tasks AS t
        WHERE t.queue = p_queue AND t.unique_key = p_key AND t.state = 'pending';
        IF FOUND THEN
            inserted := false;
            RETURN NEXT;
            RETURN;
        END IF;
    END LOOP;
END;
$$;

-- The caller holds the running row lock and, for a keyed retry, the pending-key lock.
CREATE FUNCTION obsr_task_settle_failure(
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
    WHERE t.id = p_task.id;
    RETURN next_state;
END;
$$;

CREATE FUNCTION obsr_task_fail(p_id bigint, p_attempt integer, p_error text, p_retry boolean)
RETURNS TABLE (queue text, kind text, state text) LANGUAGE plpgsql AS $$
DECLARE
    task tasks;
    settled_at timestamptz;
BEGIN
    SELECT t.* INTO task FROM tasks AS t
    WHERE t.id = p_id AND t.attempt = p_attempt AND t.state = 'running'
        AND t.lease_expires_at > now()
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

CREATE FUNCTION obsr_task_reap_expired(p_limit bigint)
RETURNS TABLE (queue text, kind text, state text) LANGUAGE plpgsql AS $$
DECLARE
    task tasks;
BEGIN
    FOR task IN
        SELECT t.* FROM tasks AS t
        WHERE t.state = 'running' AND t.lease_expires_at <= now()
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
