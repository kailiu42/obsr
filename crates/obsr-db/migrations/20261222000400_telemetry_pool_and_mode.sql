SET LOCAL lock_timeout = '2s';

ALTER TABLE build_resource_telemetry
    ADD COLUMN worker_pool text COLLATE "C",
    ADD COLUMN sizing_mode text;
