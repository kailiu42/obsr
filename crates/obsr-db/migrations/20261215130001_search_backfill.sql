SET LOCAL lock_timeout = '5s';

CREATE TABLE search_backfill_cursor (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    published boolean NOT NULL DEFAULT false,
    after_id bigint NOT NULL DEFAULT 0,
    ceiling_id bigint,
    pending bigint NOT NULL DEFAULT 0,
    completed bigint NOT NULL DEFAULT 0,
    enqueued bigint NOT NULL DEFAULT 0
);

INSERT INTO search_backfill_cursor DEFAULT VALUES;
