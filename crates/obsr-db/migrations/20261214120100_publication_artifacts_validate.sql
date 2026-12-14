SET LOCAL lock_timeout = '5s';

ALTER TABLE sign_tasks VALIDATE CONSTRAINT sign_tasks_signed_outputs_check;
ALTER TABLE published_repos VALIDATE CONSTRAINT published_repos_policy_digest_check;
