SET LOCAL lock_timeout = '5s';

CREATE TABLE leader_epochs (
    name text PRIMARY KEY,
    epoch bigint NOT NULL,
    holder text NOT NULL,
    acquired_at timestamptz NOT NULL
);
