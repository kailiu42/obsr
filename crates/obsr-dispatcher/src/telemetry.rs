//! Bounds worker observations and records sizing metrics for accepted commits.

use metrics::SharedString;
use obsr_model::types::{
    Arch, GrantRecord, ResourceTelemetry, TelemetryLogFeatures, TelemetryMetadata,
};
use obsr_proto::worker::v1::{LogSignal, ResourceTelemetry as WorkerTelemetry};

const MAX_STAGE_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub(crate) const MAX_BYTES: u64 = 1 << 50;

pub(crate) fn cleanse(raw: WorkerTelemetry) -> ResourceTelemetry {
    let duration = |value: Option<u64>| value.filter(|&value| value <= MAX_STAGE_MS);
    let bytes = |value: Option<u64>| value.filter(|&value| value <= MAX_BYTES);
    let pressure = |value: Option<u64>| value.filter(|&value| value <= MAX_STAGE_MS * 1000);
    let metadata = TelemetryMetadata {
        setup_cpu_ms: duration(raw.setup_cpu_ms),
        post_cpu_ms: duration(raw.post_cpu_ms),
        sampling_interval_ms: duration(raw.sample_interval_ms.map(u64::from)),
        sample_count: raw.sample_count.map(u64::from),
        cpu_psi_some_us: pressure(raw.cpu_pressure_us),
        memory_psi_some_us: pressure(raw.memory_pressure_us),
        io_psi_some_us: pressure(raw.io_pressure_us),
        log_features: log_features(&raw.log_signals),
        ..TelemetryMetadata::default()
    };
    let mut sample = ResourceTelemetry {
        main_wall_ms: duration(raw.main_wall_ms),
        main_cpu_ms: duration(raw.main_cpu_ms),
        setup_ms: duration(raw.setup_wall_ms),
        post_ms: duration(raw.post_wall_ms),
        working_set_peak: bytes(raw.working_set_peak_bytes),
        memory_peak: bytes(raw.memory_peak_bytes),
        disk_peak: bytes(raw.disk_peak_bytes),
        oom_kills: raw.oom_kills.map(u64::from),
        metadata: (metadata != TelemetryMetadata::default()).then_some(metadata),
        evidence: (!raw.evidence.is_empty()).then_some(raw.evidence),
        ..ResourceTelemetry::default()
    };
    sample.normalize();
    sample.evidence = sample.evidence.filter(|text| !text.is_empty());
    sample
}

fn log_features(signals: &[i32]) -> Option<TelemetryLogFeatures> {
    let (mut kernel_oom, mut enospc, mut suspected_race) = (false, false, false);
    for &signal in signals {
        match LogSignal::try_from(signal) {
            Ok(LogSignal::KernelOom) => kernel_oom = true,
            Ok(LogSignal::NoSpace) => enospc = true,
            Ok(LogSignal::ParallelRace) => suspected_race = true,
            _ => continue,
        }
        if kernel_oom && enospc && suspected_race {
            break;
        }
    }
    (kernel_oom || enospc || suspected_race).then_some(TelemetryLogFeatures {
        kernel_oom: Some(kernel_oom),
        enospc: Some(enospc),
        suspected_race: Some(suspected_race),
    })
}

pub(crate) fn record_accepted(arch: &Arch, grant: GrantRecord, sample: Option<&ResourceTelemetry>) {
    let labels = [
        ("pool", SharedString::from(grant.pool)),
        ("arch", SharedString::from(arch.as_str().to_owned())),
        ("recipe_type", SharedString::from(grant.recipe_type)),
        ("mode", SharedString::from(grant.mode.as_str())),
    ];
    metrics::histogram!("obsr_dispatcher_build_parallelism_jobs", &labels)
        .record(f64::from(grant.actual.jobs));
    let Some(sample) = sample else {
        return;
    };
    if let Some(usage) = positive(sample.working_set_peak)
        && grant.actual.charged.memory_bytes != 0
    {
        metrics::histogram!("obsr_dispatcher_memory_grant_to_usage_ratio", &labels)
            .record(grant.actual.charged.memory_bytes as f64 / usage);
    }
    if let Some(usage) = positive(sample.disk_peak)
        && grant.actual.charged.disk_bytes != 0
    {
        metrics::histogram!("obsr_dispatcher_disk_grant_to_usage_ratio", &labels)
            .record(grant.actual.charged.disk_bytes as f64 / usage);
    }
    // Both predictions were computed at the shadow grant's parallelism.
    if grant
        .shadow
        .is_none_or(|shadow| shadow.jobs != grant.actual.jobs)
    {
        return;
    }
    let Some(decision) = grant.decision else {
        return;
    };
    let prediction = &decision.inputs["prediction"];
    if let (Some(predicted), Some(actual)) = (
        prediction["memory_bytes"]
            .as_f64()
            .filter(|&value| value > 0.0),
        positive(sample.working_set_peak),
    ) {
        metrics::histogram!("obsr_dispatcher_memory_prediction_relative_error", &labels)
            .record((predicted - actual).abs() / actual);
    }
    if let (Some(predicted), Some(setup), Some(main), Some(post)) = (
        prediction["duration_ms"]
            .as_f64()
            .filter(|&value| value > 0.0),
        sample.setup_ms,
        sample.main_wall_ms,
        sample.post_ms,
    ) && let Some(actual) = positive(Some(setup + main + post))
    {
        metrics::histogram!(
            "obsr_dispatcher_duration_prediction_relative_error",
            &labels
        )
        .record((predicted - actual).abs() / actual);
    }
}

fn positive(metric: Option<u64>) -> Option<f64> {
    metric.filter(|&value| value > 0).map(|value| value as f64)
}
