SET LOCAL lock_timeout = '5s';

-- Keep bounded identity on the job even after retiring its ledger rows.
ALTER TABLE build_jobs ADD COLUMN scc_generation bigint;

UPDATE build_jobs j
SET scc_generation = s.generation
FROM scc_slot s
WHERE s.job_id = j.id;
