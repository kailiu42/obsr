SET LOCAL lock_timeout = '2s';

ALTER TABLE dispatch_reservations
    ADD COLUMN pool text COLLATE "C" NOT NULL,
    ADD COLUMN arch text COLLATE "C" NOT NULL,
    ADD CONSTRAINT dispatch_reservations_scope_key UNIQUE (pool, arch);
