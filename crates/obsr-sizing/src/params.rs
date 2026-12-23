use std::{error::Error, fmt};

use obsr_model::types::ResourceVector;
use serde::{Deserialize, Serialize};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

// Keep the defaults, Serde field names, and the validated representation in sync.
macro_rules! sizing_params {
    ($($(#[$attr:meta])* $vis:vis $field:ident : $ty:ty = $default:expr),* $(,)?) => {
        /// Validated sizing constants. Partial deserialization overrides RFC-0004 defaults.
        ///
        /// Unknown settings and values outside the supported ranges are rejected.
        #[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
        #[serde(try_from = "RawParams", into = "RawParams")]
        pub struct SizingParams {
            $($(#[$attr])* $vis $field: $ty,)*
        }

        #[derive(Clone, Copy, Serialize, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        struct RawParams {
            $($field: $ty,)*
        }

        impl Default for SizingParams {
            fn default() -> Self {
                Self { $($field: $default,)* }
            }
        }

        impl Default for RawParams {
            fn default() -> Self {
                SizingParams::default().into()
            }
        }

        impl From<SizingParams> for RawParams {
            fn from(params: SizingParams) -> Self {
                Self { $($field: params.$field,)* }
            }
        }

        impl TryFrom<RawParams> for SizingParams {
            type Error = InvalidSizingParam;

            fn try_from(raw: RawParams) -> Result<Self, Self::Error> {
                let params = Self { $($field: raw.$field,)* };
                params.validate()?;
                Ok(params)
            }
        }
    };
}

sizing_params! {
    pub(crate) sample_window: usize = 20,
    // 2^(-1/5): weight of an observation one sample older.
    pub(crate) sample_decay: f64 = 0.870_550_563_296_124_1,
    pub(crate) prior_slope_bytes: u64 = 512 * MIB,
    pub(crate) disk_multiplier: f64 = 1.3,
    pub(crate) disk_padding_bytes: u64 = 2 * GIB,
    pub(crate) floor_successes: usize = 5,
    pub(crate) floor_decay: f64 = 0.85,
    pub(crate) drift_samples: usize = 2,
    pub(crate) drift_fraction: f64 = 0.4,
    pub(crate) platform_fraction: f64 = 0.1,
    pub(crate) race_confirmations: usize = 2,
    pub(crate) default_resources: ResourceVector = ResourceVector {
        cpu_millis: 4_000,
        memory_bytes: 8 * GIB,
        disk_bytes: 20 * GIB,
    },
    pub(crate) default_jobs: u32 = 4,
    pub(crate) default_duration_seconds: u64 = 1200,
    pub(crate) memory_sigma: f64 = 3.0,
    pub(crate) memory_multiplier: f64 = 1.15,
    pub(crate) memory_padding_bytes: u64 = 512 * MIB,
    pub(crate) version_multiplier: f64 = 1.25,
    pub(crate) pressure_min: f64 = 0.05,
    pub(crate) pressure_max: f64 = 4.0,
    pub(crate) urgency_base: f64 = 0.05,
    pub(crate) urgency_tail: f64 = 0.5,
    pub(crate) verified_multiplier: u32 = 2,
    pub(crate) exploration_fraction: f64 = 0.05,
    pub(crate) exploration_pressure: f64 = 0.5,
    pub(crate) retry_limit: u8 = 3,
    pub(crate) strong_memory_retry_percent: u32 = 150,
    pub(crate) weak_memory_retry_percent: u32 = 200,
    pub(crate) disk_retry_percent: u32 = 200,
    /// Lookback window for evaluating automatic suspension.
    pub suspension_window_seconds: i64 = 604_800,
    /// Minimum number of out-of-memory attempts required for suspension.
    pub suspension_min_oom_attempts: i64 = 5,
    /// Out-of-memory attempt percentage threshold for suspension.
    pub suspension_oom_percent: i32 = 3,
    /// Wait before an eligible queue head can reserve capacity.
    pub starvation_wait_seconds: u64 = 300,
    /// Minimum lifetime after the expected start of a held job.
    pub reservation_grace_seconds: u64 = 600,
    /// Minimum fraction of the first fitting job's tail needed to overtake it.
    pub packing_tail_ratio: f64 = 0.5,
}

/// The sizing setting whose value is unsupported or conflicts with other settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidSizingParam(&'static str);

impl fmt::Display for InvalidSizingParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid sizing parameter: {}", self.0)
    }
}

impl Error for InvalidSizingParam {}

impl SizingParams {
    /// Returns the RFC defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the fallback duration in seconds for builds without a timing estimate.
    #[must_use]
    pub fn default_duration_seconds(&self) -> u64 {
        self.default_duration_seconds
    }

    /// Returns the static sizing baseline and its parallelism.
    #[must_use]
    pub fn static_defaults(&self) -> (ResourceVector, u32) {
        (self.default_resources, self.default_jobs)
    }

    /// Bounds exploration around a parallelism baseline.
    #[must_use]
    pub fn extrapolated_jobs(&self, baseline: u32) -> u32 {
        baseline.saturating_mul(self.verified_multiplier)
    }

    fn validate(&self) -> Result<(), InvalidSizingParam> {
        let bounded = |value: f64, minimum: f64| value.is_finite() && value >= minimum;
        let probability = |value: f64| (0.0..=1.0).contains(&value);
        let unit_decay = |value: f64| value > 0.0 && value <= 1.0;
        let window_count = |count: usize| (1..=self.sample_window).contains(&count);
        for (name, valid) in [
            ("sample_window", self.sample_window > 0),
            ("sample_decay", unit_decay(self.sample_decay)),
            ("disk_multiplier", bounded(self.disk_multiplier, 1.0)),
            ("floor_successes", window_count(self.floor_successes)),
            (
                "floor_decay",
                self.floor_decay > 0.0 && self.floor_decay < 1.0,
            ),
            ("drift_samples", window_count(self.drift_samples)),
            ("drift_fraction", probability(self.drift_fraction)),
            ("platform_fraction", probability(self.platform_fraction)),
            ("race_confirmations", window_count(self.race_confirmations)),
            ("default_jobs", self.default_jobs > 0),
            (
                "default_duration_seconds",
                self.default_duration_seconds > 0,
            ),
            (
                "default_resources",
                self.default_resources.cpu_millis > 0
                    && self.default_resources.memory_bytes > 0
                    && self.default_resources.disk_bytes > 0,
            ),
            ("memory_sigma", bounded(self.memory_sigma, 0.0)),
            ("memory_multiplier", bounded(self.memory_multiplier, 1.0)),
            (
                "version_multiplier",
                bounded(self.version_multiplier, self.memory_multiplier),
            ),
            (
                "pressure_min",
                bounded(self.pressure_min, f64::MIN_POSITIVE),
            ),
            (
                "pressure_max",
                bounded(self.pressure_max, self.pressure_min),
            ),
            ("urgency_base", bounded(self.urgency_base, 0.0)),
            ("urgency_tail", bounded(self.urgency_tail, 0.0)),
            ("verified_multiplier", self.verified_multiplier > 0),
            (
                "exploration_fraction",
                probability(self.exploration_fraction),
            ),
            (
                "exploration_pressure",
                bounded(self.exploration_pressure, 0.0),
            ),
            ("retry_limit", self.retry_limit <= 3),
            (
                "strong_memory_retry_percent",
                self.strong_memory_retry_percent > 100,
            ),
            (
                "weak_memory_retry_percent",
                self.weak_memory_retry_percent > 100,
            ),
            ("disk_retry_percent", self.disk_retry_percent > 100),
            (
                "suspension_window_seconds",
                self.suspension_window_seconds > 0,
            ),
            (
                "suspension_min_oom_attempts",
                self.suspension_min_oom_attempts > 0,
            ),
            (
                "suspension_oom_percent",
                (1..=100).contains(&self.suspension_oom_percent),
            ),
            (
                "starvation_wait_seconds",
                (1..=86_400).contains(&self.starvation_wait_seconds),
            ),
            (
                "reservation_grace_seconds",
                (1..=86_400).contains(&self.reservation_grace_seconds),
            ),
            ("packing_tail_ratio", probability(self.packing_tail_ratio)),
        ] {
            if !valid {
                return Err(InvalidSizingParam(name));
            }
        }
        Ok(())
    }
}
