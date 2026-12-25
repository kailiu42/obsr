use std::fmt;

use crate::builder::v1::{BuildSpec, Capabilities, File, Hello, Log, Start};
use crate::worker::v1::{
    AssignJob, CommitResultRequest, JobProgress, LeaseRenewed, ResourceTelemetry,
    YoctoBitbakeSnapshot, YoctoBlocked, YoctoBuildArtifact, YoctoBuildOutput, YoctoExecution,
    YoctoFailed, YoctoInputRef, YoctoLayerSnapshot, YoctoSucceeded, YoctoTask, YoctoUnitResult,
    yocto_unit_result,
};
use crate::yocto::is_context_digest;

impl fmt::Debug for AssignJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssignJob")
            .field("job_id", &self.job_id)
            .field("attempt", &self.attempt)
            .field("lease_id", &self.lease_id)
            .field("lease_expires_at", &self.lease_expires_at)
            .field("grant", &self.grant)
            .field("yocto_task", &self.yocto_task)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CommitResultRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitResultRequest")
            .field("job_id", &self.job_id)
            .field("attempt", &self.attempt)
            .field("lease_id", &self.lease_id)
            .field("outcome", &self.outcome())
            .field("file_count", &self.files.len())
            .field("telemetry", &self.telemetry)
            .field("boot_failure", &self.boot_failure)
            .field("yocto_output", &self.yocto_output)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for JobProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobProgress")
            .field("job_id", &self.job_id)
            .field("attempt", &self.attempt)
            .field("lease_id", &self.lease_id)
            .field("sequence", &self.sequence)
            .field("completed", &self.completed)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for YoctoTask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoTask")
            .field("schema_version", &self.schema_version)
            .field("plan_id", &self.plan_id)
            .field("mode", &self.mode())
            .field("unit_count", &self.units.len())
            .field("layer_count", &self.layers.len())
            .field("input_count", &self.inputs.len())
            .field("execution", &self.execution)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for YoctoLayerSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoLayerSnapshot")
            .field("snapshot_id", &self.snapshot_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for YoctoExecution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("YoctoExecution");
        debug.field("release", &self.release());
        if is_context_digest(&self.context_digest) {
            debug.field("context_digest", &self.context_digest);
        }
        debug
            .field("target_count", &self.targets.len())
            .field("revision_count", &self.revisions.len())
            .field("domain_chain", &self.domain_chain)
            .field("local_conf_bytes", &self.local_conf.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for YoctoBitbakeSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoBitbakeSnapshot")
            .field("snapshot_id", &self.snapshot_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for YoctoInputRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoInputRef")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for YoctoBuildOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoBuildOutput")
            .field("schema_version", &self.schema_version)
            .field("unit_count", &self.units.len())
            .field("artifact_count", &self.artifacts.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for YoctoUnitResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoUnitResult")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for yocto_unit_result::Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Succeeded(value) => value.fmt(f),
            Self::Failed(value) => value.fmt(f),
            Self::Blocked(value) => value.fmt(f),
        }
    }
}

impl fmt::Debug for YoctoSucceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoSucceeded").finish_non_exhaustive()
    }
}

impl fmt::Debug for YoctoFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoFailed")
            .field("has_signature", &self.actual_signature.is_some())
            .field("details_bytes", &self.details.as_ref().map(String::len))
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for YoctoBlocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoBlocked").finish_non_exhaustive()
    }
}

impl fmt::Debug for YoctoBuildArtifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoBuildArtifact")
            .field("size", &self.size)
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

impl fmt::Debug for BuildSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuildSpec")
            .field("format", &self.format())
            .field(
                "object_count",
                &self.inputs.as_ref().map(|inputs| inputs.objects.len()),
            )
            .field("required_feature_count", &self.required_features.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Hello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hello")
            .field("challenge_bytes", &self.challenge.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Capabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Capabilities")
            .field("challenge_response_bytes", &self.challenge_response.len())
            .field("supported_feature_count", &self.supported_features.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Start {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Start")
            .field("spec_bytes", &self.spec.len())
            .field("spec_sha256_bytes", &self.spec_sha256.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Log {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Log")
            .field("offset", &self.offset)
            .field("data_bytes", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for File {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("File")
            .field("id", &self.id)
            .field("offset", &self.offset)
            .field("data_bytes", &self.data.len())
            .finish_non_exhaustive()
    }
}
