SET LOCAL lock_timeout = '5s';

ALTER TABLE published_repos VALIDATE CONSTRAINT published_repos_served_empty_check;
