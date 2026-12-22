use std::fmt;

use crate::worker::v1::{AssignJob, LeaseRenewed, ResourceTelemetry};

impl fmt::Debug for AssignJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssignJob")
            .field("job_id", &self.job_id)
            .field("attempt", &self.attempt)
            .field("lease_id", &self.lease_id)
            .field("lease_expires_at", &self.lease_expires_at)
            .field("grant", &self.grant)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for LeaseRenewed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseRenewed")
            .field("job_id", &self.job_id)
            .field("attempt", &self.attempt)
            .field("lease_id", &self.lease_id)
            .field("lease_expires_at", &self.lease_expires_at)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ResourceTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceTelemetry")
            .field("setup_wall_ms", &self.setup_wall_ms)
            .field("setup_cpu_ms", &self.setup_cpu_ms)
            .field("main_wall_ms", &self.main_wall_ms)
            .field("main_cpu_ms", &self.main_cpu_ms)
            .field("post_wall_ms", &self.post_wall_ms)
            .field("post_cpu_ms", &self.post_cpu_ms)
            .field("working_set_peak_bytes", &self.working_set_peak_bytes)
            .field("memory_peak_bytes", &self.memory_peak_bytes)
            .field("disk_peak_bytes", &self.disk_peak_bytes)
            .field("oom_kills", &self.oom_kills)
            .field("disk_evictions", &self.disk_evictions)
            .field("cpu_pressure_us", &self.cpu_pressure_us)
            .field("memory_pressure_us", &self.memory_pressure_us)
            .field("io_pressure_us", &self.io_pressure_us)
            .field("sample_interval_ms", &self.sample_interval_ms)
            .field("sample_count", &self.sample_count)
            .field("log_signals", &self.log_signals)
            .field("evidence_bytes", &self.evidence.len())
            .finish_non_exhaustive()
    }
}
