SET LOCAL lock_timeout = '5s';

ALTER TABLE sign_tasks
    ADD COLUMN deferrals integer NOT NULL DEFAULT 0,
    DROP CONSTRAINT sign_tasks_attempt_check,
    ADD CONSTRAINT sign_tasks_attempt_check CHECK (
        max_attempts > 0
        AND deferrals BETWEEN 0 AND attempt
        AND attempt - deferrals BETWEEN 0 AND max_attempts
        AND (state <> 'running' OR attempt - deferrals > 0)
        AND (state <> 'pending' OR attempt - deferrals < max_attempts)
    ) NOT VALID;
