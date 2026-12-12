SET LOCAL lock_timeout = '5s';

-- BSSched::BuildRepo groups jobless _repository uploads under _volatile.
ALTER TABLE binaries
    ALTER COLUMN job_id DROP NOT NULL,
    ALTER COLUMN job_attempt DROP NOT NULL,
    DROP CONSTRAINT binaries_origin_check,
    ADD CONSTRAINT binaries_origin_check CHECK (
        CASE WHEN package_name = '_volatile'
             THEN num_nonnulls(job_id, job_attempt) = 0
             ELSE num_nonnulls(job_id, job_attempt) = 2 AND job_id > 0 AND job_attempt > 0
        END
    ) NOT VALID;
