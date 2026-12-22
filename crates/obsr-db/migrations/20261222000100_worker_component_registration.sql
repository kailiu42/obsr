SET LOCAL lock_timeout = '5s';

CREATE SEQUENCE worker_component_registration_seq AS bigint NO CYCLE;

ALTER TABLE workers ADD COLUMN component_registration bigint;
