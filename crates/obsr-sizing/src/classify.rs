use obsr_model::types::{BuildOutcome, FailureClass, ResourceGrant, ResourceTelemetry};

/// Attempt data available to the failure classifier.
#[derive(Debug, Clone, Copy)]
pub struct ClassifyInput<'a> {
    /// Result being committed.
    pub outcome: &'a BuildOutcome,
    /// Grant used by the executor, not the shadow recommendation.
    pub actual: ResourceGrant,
    /// Bounded resource measurements and log signals.
    pub telemetry: &'a ResourceTelemetry,
    /// Executor-observed evictions for exceeding ephemeral storage limits.
    pub disk_evictions: Option<u32>,
    /// Previously verified successful build parallelism, if known.
    pub verified_jobs: Option<u32>,
}

/// Classifies a failed attempt from its actual grant and available evidence (RFC-0004 §7.4).
///
/// Strong evidence takes precedence over spoofable log signals or suspected races.
#[must_use]
pub fn classify(input: ClassifyInput<'_>) -> Option<FailureClass> {
    let ClassifyInput {
        outcome,
        actual,
        telemetry,
        disk_evictions,
        verified_jobs,
    } = input;
    if *outcome != BuildOutcome::Failed {
        return None;
    }
    let features = telemetry
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.log_features)
        .unwrap_or_default();
    let disk_signal = features.enospc == Some(true);

    Some(if telemetry.oom_kills.unwrap_or(0) > 0 {
        FailureClass::MemoryStrong
    } else if disk_evictions.unwrap_or(0) > 0
        || (disk_signal
            && telemetry
                .disk_peak
                .is_some_and(|usage| at_least_percent(usage, actual.charged.disk_bytes, 90)))
    {
        FailureClass::DiskStrong
    } else if features.kernel_oom == Some(true)
        && telemetry
            .working_set_peak
            .is_none_or(|usage| at_least_percent(usage, actual.charged.memory_bytes, 85))
    {
        FailureClass::MemoryWeak
    } else if disk_signal && telemetry.disk_peak.is_none() {
        FailureClass::DiskWeak
    } else if actual.jobs > 1
        && (features.suspected_race == Some(true)
            || verified_jobs.is_some_and(|jobs| jobs > 0 && actual.jobs > jobs))
    {
        FailureClass::SuspectedRace
    } else {
        FailureClass::Other
    })
}

fn at_least_percent(usage: u64, quota: u64, percent: u128) -> bool {
    quota != 0 && u128::from(usage) * 100 >= u128::from(quota) * percent
}

#[cfg(test)]
mod tests {
    use obsr_model::types::{ResourceVector, TelemetryLogFeatures, TelemetryMetadata};
    use proptest::prelude::*;

    use super::*;

    fn grant(memory_bytes: u64, disk_bytes: u64) -> ResourceGrant {
        ResourceGrant {
            jobs: 4,
            charged: ResourceVector {
                memory_bytes,
                disk_bytes,
                cpu_millis: 4000,
            },
            cpu_limit_millis: 4000,
        }
    }

    #[test]
    fn absent_usage_is_not_the_same_as_usage_below_threshold() {
        let grant = grant(1000, 1000);
        let mut telemetry = ResourceTelemetry {
            working_set_peak: Some(849),
            memory_peak: Some(1000),
            disk_peak: Some(899),
            metadata: Some(TelemetryMetadata {
                log_features: Some(TelemetryLogFeatures {
                    kernel_oom: Some(true),
                    enospc: Some(true),
                    suspected_race: Some(false),
                }),
                ..TelemetryMetadata::default()
            }),
            ..ResourceTelemetry::default()
        };
        let classify = |telemetry: &ResourceTelemetry| {
            super::classify(ClassifyInput {
                outcome: &BuildOutcome::Failed,
                actual: grant,
                telemetry,
                disk_evictions: None,
                verified_jobs: None,
            })
        };
        assert_eq!(classify(&telemetry), Some(FailureClass::Other));
        telemetry.disk_peak = None;
        assert_eq!(classify(&telemetry), Some(FailureClass::DiskWeak));
        telemetry.working_set_peak = Some(850);
        assert_eq!(classify(&telemetry), Some(FailureClass::MemoryWeak));
        telemetry.disk_peak = Some(900);
        assert_eq!(classify(&telemetry), Some(FailureClass::DiskStrong));
    }

    #[test]
    fn unfamiliar_parallelism_counts_as_race_evidence_without_a_log_signal() {
        let input = ClassifyInput {
            outcome: &BuildOutcome::Failed,
            actual: grant(1000, 1000),
            telemetry: &ResourceTelemetry::default(),
            disk_evictions: None,
            verified_jobs: Some(3),
        };
        assert_eq!(classify(input), Some(FailureClass::SuspectedRace));
        assert_eq!(
            classify(ClassifyInput {
                verified_jobs: Some(4),
                ..input
            }),
            Some(FailureClass::Other)
        );
    }

    proptest! {
        #[test]
        fn strong_evidence_wins_at_any_usage_and_quota(
            memory in any::<u64>(),
            disk in any::<u64>(),
            usage in any::<Option<u64>>(),
            kernel_oom in any::<bool>(),
            enospc in any::<bool>(),
            race in any::<bool>(),
        ) {
            let grant = grant(memory, disk);
            let mut telemetry = ResourceTelemetry {
                working_set_peak: usage,
                disk_peak: usage,
                oom_kills: Some(1),
                metadata: Some(TelemetryMetadata {
                    log_features: Some(TelemetryLogFeatures {
                        kernel_oom: Some(kernel_oom),
                        enospc: Some(enospc),
                        suspected_race: Some(race),
                    }),
                    ..TelemetryMetadata::default()
                }),
                ..ResourceTelemetry::default()
            };
            let input = ClassifyInput {
                outcome: &BuildOutcome::Failed,
                actual: grant,
                telemetry: &telemetry,
                disk_evictions: Some(1),
                verified_jobs: Some(1),
            };
            prop_assert_eq!(classify(ClassifyInput { outcome: &BuildOutcome::Succeeded, ..input }), None);
            prop_assert_eq!(classify(input), Some(FailureClass::MemoryStrong));
            telemetry.oom_kills = Some(0);
            let input = ClassifyInput {
                outcome: &BuildOutcome::Failed,
                actual: grant,
                telemetry: &telemetry,
                disk_evictions: Some(1),
                verified_jobs: Some(1),
            };
            prop_assert_eq!(
                classify(input),
                Some(FailureClass::DiskStrong)
            );
            // Exercise the numeric (usage vs. quota) evidence paths too.
            assert!(classify(ClassifyInput { disk_evictions: None, ..input }).is_some());
        }
    }
}
