SET LOCAL lock_timeout = '5s';

ALTER TABLE build_jobs
    ADD COLUMN max_attempts integer NOT NULL DEFAULT 5,
    ADD COLUMN badhosts jsonb NOT NULL DEFAULT '{}'::jsonb;

-- Preserve historical attempts, including active leases issued before this cap.
UPDATE build_jobs SET max_attempts = attempt WHERE attempt > 5;

ALTER TABLE build_jobs
    ADD CONSTRAINT build_jobs_attempt_limit_check
        CHECK (max_attempts > 0 AND attempt <= max_attempts) NOT VALID,
    ADD CONSTRAINT build_jobs_badhosts_check
        CHECK (jsonb_typeof(badhosts) = 'object') NOT VALID;

CREATE FUNCTION build_cancel_rank(text) RETURNS integer LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE $1
        WHEN 'discard' THEN 3
        WHEN 'kill' THEN 2
        WHEN 'badhost' THEN 1
        ELSE 0
    END
$$;

CREATE OR REPLACE FUNCTION check_build_jobs_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.attempt < OLD.attempt
        OR (NEW.lease_id IS NOT NULL AND OLD.lease_id IS NOT NULL AND NEW.lease_id < OLD.lease_id)
        OR (NEW.state <> OLD.state AND NOT CASE OLD.state
            WHEN 'scheduled' THEN NEW.state IN ('dispatched', 'cancelled', 'failed')
            WHEN 'dispatched' THEN NEW.state IN ('building', 'scheduled', 'signing', 'finished', 'cancelled')
            WHEN 'building' THEN NEW.state IN ('scheduled', 'signing', 'finished', 'cancelled')
            WHEN 'signing' THEN NEW.state IN ('finished', 'cancelled')
            WHEN 'finished' THEN NEW.state IN ('done', 'cancelled', 'failed')
            ELSE false
        END)
    THEN
        RAISE check_violation USING CONSTRAINT = 'build_jobs_transition',
            MESSAGE = 'invalid build job transition';
    END IF;

    IF OLD.state IN ('dispatched', 'building')
        AND NEW.state IN ('dispatched', 'building')
        AND NEW.attempt = OLD.attempt
        AND build_cancel_rank(NEW.cancel_mode) < build_cancel_rank(OLD.cancel_mode)
    THEN
        RAISE check_violation USING CONSTRAINT = 'build_jobs_cancel_monotonic',
            MESSAGE = 'build job cancellation cannot be downgraded';
    END IF;
    RETURN NEW;
END
$$;
