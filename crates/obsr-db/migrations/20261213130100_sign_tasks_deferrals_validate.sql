SET LOCAL lock_timeout = '5s';

ALTER TABLE sign_tasks VALIDATE CONSTRAINT sign_tasks_attempt_check;
