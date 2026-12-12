SET LOCAL lock_timeout = '5s';

-- Partitioned parents cannot be indexed concurrently. History inserts wait
-- while PostgreSQL builds the indexes on the individual partitions.
CREATE INDEX build_job_history_package_idx
    ON build_job_history (project_name, repository_name, arch, package_name,
                          finished_at DESC, job_id DESC, attempt DESC);
