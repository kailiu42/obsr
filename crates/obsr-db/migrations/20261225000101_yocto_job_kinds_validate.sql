SET LOCAL lock_timeout = '5s';

ALTER TABLE build_jobs VALIDATE CONSTRAINT build_jobs_payload_check;
ALTER TABLE storage_shards VALIDATE CONSTRAINT storage_shards_kind_check;
