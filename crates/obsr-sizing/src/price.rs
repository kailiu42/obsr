use std::cell::OnceCell;

use obsr_model::types::{
    EffectivePolicy, ProfileSample, ResourceGrant, ResourceProfile, ResourceVector, SizingDecision,
};
use serde_json::json;

use crate::{
    SizingParams, bounds, fit,
    jobs::{self, MILLICORES_PER_CORE, Timing},
};

/// Profiles the caller has already checked for eligibility and read permission.
#[derive(Debug, Default, Clone, Copy)]
pub struct ColdStart<'a> {
    /// Same package in another repository or architecture of the same project.
    pub same_package: Option<&'a ResourceProfile>,
    /// Readable source of a link or branch.
    pub readable_source: Option<&'a ResourceProfile>,
    /// Site-wide median for the same recipe type.
    pub recipe_median: Option<&'a ResourceProfile>,
}

/// Global pressure and capacity used to price resource consumption.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClusterLoad {
    /// Running and queued CPU demand divided by cluster CPU capacity.
    pub cpu_pressure: f64,
    /// Running and queued memory demand divided by cluster memory capacity.
    pub memory_pressure: f64,
    /// Total cluster capacity, not currently free resources.
    pub capacity: ResourceVector,
}

/// All inputs to one deterministic sizing quote.
#[derive(Debug, Clone)]
pub struct PriceInput<'a> {
    /// Stable job identity used solely to sample reproducible exploration.
    pub job_id: i64,
    /// Current package profile, when available.
    pub profile: Option<&'a ResourceProfile>,
    /// Eligible fallback estimates, consulted independently for each missing dimension.
    pub cold_start: ColdStart<'a>,
    /// Current version and release, when known.
    pub versrel: Option<&'a str>,
    /// Cluster pricing inputs.
    pub load: ClusterLoad,
    /// Capacity of the worker whose limits constrain the quote.
    pub worker_capacity: ResourceVector,
    /// Effective project and package resource ceilings.
    pub policy: &'a EffectivePolicy,
    /// Recipe-imposed hard bound on parallelism.
    pub maxjobs: Option<u32>,
    /// Static parallelism, subject to hard job and CPU limits instead of learned job limits.
    pub fixed_jobs: Option<u32>,
    /// Estimated remaining dependency-chain length after this build.
    pub tail_seconds: u64,
    /// Longest remaining dependency chain in the current queue.
    pub max_tail_seconds: u64,
    /// Whether the job is on a critical path, where exploration is disabled.
    pub critical: bool,
    /// Minimum desired resource charge, subordinate to hard limits.
    pub resource_floor: ResourceVector,
    /// Attempt-specific hard bound on parallelism.
    pub retry_jobs_cap: Option<u32>,
}

/// Workload prediction at the quoted parallelism, before hard resource caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prediction {
    /// Expected unreclaimable working set, before quota headroom.
    pub memory_bytes: u64,
    /// Predicted disk requirement, including fitted disk headroom.
    pub disk_bytes: u64,
    /// Fixed stages plus main build time, or `None` when timing is unknown.
    pub duration_ms: Option<u64>,
}

/// Typed, project-reader-safe explanations of a sizing quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindingCondition {
    /// The duration and resource cost objective selected the rung.
    OptimizedCost,
    /// Parallelism was configured instead of selected by the sizing model.
    FixedJobs,
    /// Static parallelism was used because timing is unknown.
    StaticTiming,
    /// Static memory was used because no working set estimate exists.
    StaticMemory,
    /// Static disk was used because no disk estimate exists.
    StaticDisk,
    /// A package version change increased the memory headroom.
    VersionChange,
    /// Estimated memory variability determined the headroom.
    MemoryVariabilityMargin,
    /// The percentage margin on predicted memory determined the headroom.
    MemoryProportionalMargin,
    /// The minimum additive memory margin determined the headroom.
    MemoryMinimumMargin,
    /// A lower bound learned from memory failures raised the quote.
    LearnedMemoryFloor,
    /// The caller's attempt-specific resource floor affected the quote.
    ResourceFloor,
    /// Project or package policy restricted parallelism.
    PolicyJobsCap,
    /// The build recipe restricted parallelism.
    RecipeJobsCap,
    /// Prior race-related failures restricted parallelism.
    RaceCap,
    /// A previous build ran out of memory at this worker's effective ceiling.
    MemoryFailureJobsCap,
    /// The attempt's retry ceiling restricted parallelism.
    RetryJobsCap,
    /// The quote reached the maximum range of verified parallelism.
    VerifiedJobsCap,
    /// More parallelism did not significantly improve measured duration.
    TimingPlateau,
    /// The CPU ceiling restricted the quote.
    CpuLimit,
    /// The memory ceiling restricted the quote or its parallelism.
    MemoryLimit,
    /// The disk ceiling restricted the quote.
    DiskLimit,
    /// The quote sampled an adjacent parallelism rung for learning.
    Exploration,
    /// A zero limit prevents a usable grant.
    NoCapacity,
}

impl BindingCondition {
    fn reason(self) -> &'static str {
        match self {
            Self::OptimizedCost => "balanced build duration and resource cost",
            Self::FixedJobs => "configured static parallelism",
            Self::StaticTiming => "static parallelism without timing evidence",
            Self::StaticMemory => "static memory without working set evidence",
            Self::StaticDisk => "static disk without disk usage evidence",
            Self::VersionChange => "additional memory margin after a version change",
            Self::MemoryVariabilityMargin => "working set prediction plus observed variability",
            Self::MemoryProportionalMargin => "working set prediction plus proportional headroom",
            Self::MemoryMinimumMargin => "working set prediction plus minimum headroom",
            Self::LearnedMemoryFloor => "memory floor learned from failures",
            Self::ResourceFloor => "attempt-specific resource floor",
            Self::PolicyJobsCap => "policy parallelism limit",
            Self::RecipeJobsCap => "recipe parallelism limit",
            Self::RaceCap => "parallelism limited after race-related failures",
            Self::MemoryFailureJobsCap => {
                "parallelism limited after an out-of-memory build at the memory ceiling"
            }
            Self::RetryJobsCap => "retry parallelism limit",
            Self::VerifiedJobsCap => "limited extrapolation beyond verified parallelism",
            Self::TimingPlateau => "no meaningful speedup beyond the timing plateau",
            Self::CpuLimit => "CPU limit",
            Self::MemoryLimit => "memory limit",
            Self::DiskLimit => "disk limit",
            Self::Exploration => "sampled an adjacent parallelism rung",
            Self::NoCapacity => "a zero limit prevents a usable grant",
        }
    }
}

/// A proposed grant with predictions, typed constraints, and a persisted explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PricedGrant {
    /// Bounded grant; never dispatch it without checking [`Self::is_dispatchable`].
    pub grant: ResourceGrant,
    /// Public reasons and an administrator-only input snapshot.
    pub decision: SizingDecision,
    /// Predicted resource demand and duration before caps.
    pub prediction: Prediction,
    /// Structured counterparts to the user-facing reasons.
    pub conditions: Vec<BindingCondition>,
}

impl PricedGrant {
    /// Whether this quote has positive parallelism and a usable grant in every dimension.
    #[must_use]
    pub fn is_dispatchable(&self) -> bool {
        self.grant.jobs > 0
            && self.grant.charged.cpu_millis > 0
            && self.grant.charged.memory_bytes > 0
            && self.grant.charged.disk_bytes > 0
    }
}

#[derive(Clone, Copy)]
enum MemoryCurve {
    Linear { base: f64, per_job: f64 },
    Anchored { jobs: u32, peak: f64, per_job: f64 },
}

impl MemoryCurve {
    fn peak(self, jobs: u32) -> f64 {
        match self {
            Self::Linear { base, per_job } => base + per_job * f64::from(jobs),
            Self::Anchored {
                jobs: anchor,
                peak,
                per_job,
            } => peak + per_job * f64::from(jobs.saturating_sub(anchor)),
        }
    }

    fn snapshot(self) -> serde_json::Value {
        match self {
            Self::Linear { base, per_job } => json!({ "base": base, "per_job": per_job }),
            Self::Anchored {
                jobs,
                peak,
                per_job,
            } => json!({ "anchor_jobs": jobs, "anchor_peak": peak, "per_job": per_job }),
        }
    }
}

struct MemoryQuote<'a> {
    model: Option<MemoryCurve>,
    sigma: f64,
    version_changed: bool,
    learned_floor: u64,
    requested_floor: u64,
    params: &'a SizingParams,
}

impl MemoryQuote<'_> {
    fn peak(&self, jobs: u32) -> f64 {
        self.model
            .map_or(self.params.default_resources.memory_bytes as f64, |model| {
                model.peak(jobs)
            })
    }

    fn base_quota(&self, jobs: u32, multiplier: f64) -> u64 {
        let Some(model) = self.model else {
            return self.params.default_resources.memory_bytes;
        };
        let [variability, proportional, minimum] = self.margins(model.peak(jobs), multiplier);
        bounds::ceil_bytes(variability.max(proportional).max(minimum))
    }

    fn margins(&self, peak: f64, multiplier: f64) -> [f64; 3] {
        [
            peak + self.params.memory_sigma * self.sigma,
            peak * multiplier,
            peak + self.params.memory_padding_bytes as f64,
        ]
    }

    fn padded_quota(&self, jobs: u32) -> u64 {
        self.base_quota(jobs, self.multiplier())
    }

    fn multiplier(&self) -> f64 {
        if self.version_changed {
            self.params.version_multiplier
        } else {
            self.params.memory_multiplier
        }
    }

    fn with_floors(&self, padded: u64) -> u64 {
        padded
            .max(self.learned_floor)
            .max(self.requested_floor)
            .max(1)
    }
}

#[derive(Clone, Copy)]
enum Source {
    Current,
    SamePackage,
    ReadableLink,
    RecipeMedian,
    Static,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::SamePackage => "same_package",
            Self::ReadableLink => "readable_source",
            Self::RecipeMedian => "recipe_median",
            Self::Static => "static",
        }
    }
}

struct Candidate<'a> {
    source: Source,
    profile: Option<&'a ResourceProfile>,
    samples: OnceCell<&'a [ProfileSample]>,
}

impl<'a> Candidate<'a> {
    fn samples(&self, params: &SizingParams) -> &'a [ProfileSample] {
        self.samples.get_or_init(|| {
            self.profile
                .map_or(&[], |profile| fit::fitted_samples(profile, params))
        })
    }
}

fn first_estimate<'a, T>(
    sources: &[Candidate<'a>],
    estimate: impl Fn(&Candidate<'a>, &'a ResourceProfile) -> Option<T>,
) -> Option<(Source, T)> {
    sources.iter().find_map(|candidate| {
        estimate(candidate, candidate.profile?).map(|value| (candidate.source, value))
    })
}

fn pressure(value: f64, params: &SizingParams) -> f64 {
    if value.is_nan() {
        params.pressure_max
    } else {
        value.clamp(params.pressure_min, params.pressure_max)
    }
}

fn version_changed(input: &PriceInput<'_>) -> bool {
    let previous = input.profile.and_then(|profile| {
        profile
            .samples
            .iter()
            .rev()
            .find_map(|sample| sample.versrel.as_deref())
    });
    previous
        .zip(input.versrel)
        .is_some_and(|(old, current)| fit::version(old) != fit::version(current))
}

fn runtime_cpu(jobs: u32, limit: u64) -> u64 {
    (u64::from(jobs) * MILLICORES_PER_CORE).min(limit)
}

/// Price a build at fixed parallelism or across eligible rungs without I/O or global state.
#[must_use]
pub fn price(input: PriceInput<'_>, params: &SizingParams) -> PricedGrant {
    use BindingCondition as Bind;

    let sources = [
        (Source::Current, input.profile),
        (Source::SamePackage, input.cold_start.same_package),
        (Source::ReadableLink, input.cold_start.readable_source),
        (Source::RecipeMedian, input.cold_start.recipe_median),
    ]
    .map(|(source, profile)| Candidate {
        source,
        profile,
        samples: OnceCell::new(),
    });
    let timing_scope = if input.fixed_jobs.is_some() {
        fit::TimingScope::Duration
    } else {
        fit::TimingScope::Price
    };
    let timing = first_estimate(&sources, |candidate, profile| {
        Timing::from_profile(profile, || candidate.samples(params), params, timing_scope)
    });
    let memory = first_estimate(&sources, |candidate, profile| {
        let samples = candidate.samples(params);
        let model = if let Some((jobs, peak)) = fit::memory_anchor(samples, params) {
            MemoryCurve::Anchored {
                jobs,
                peak,
                per_job: (params.prior_slope_bytes as f64).max(peak / f64::from(jobs)),
            }
        } else {
            let base = bounds::coefficient(profile.mem_base);
            let per_job = bounds::coefficient(profile.mem_per_job);
            base.or(per_job)?;
            MemoryCurve::Linear {
                base: base.unwrap_or(0.0),
                per_job: per_job.unwrap_or(0.0),
            }
        };
        Some((model, fit::memory_sigma(profile, samples, params)))
    });
    let disk = first_estimate(&sources, |_, profile| {
        bounds::coefficient(profile.disk_bound)
    });
    let memory_source = memory.map_or(Source::Static, |(source, _)| source);
    let memory = MemoryQuote {
        model: memory.map(|(_, (model, _))| model),
        sigma: memory.map_or(0.0, |(_, (_, sigma))| bounds::nonnegative(sigma)),
        version_changed: memory.is_some() && version_changed(&input),
        learned_floor: input.profile.and_then(|p| p.mem_floor).unwrap_or(0),
        requested_floor: input.resource_floor.memory_bytes,
        params,
    };
    let disk_prediction = disk.map_or(params.default_resources.disk_bytes, |(_, value)| {
        bounds::ceil_bytes(value)
    });
    let disk_quota = disk_prediction.max(input.resource_floor.disk_bytes).max(1);
    let caps = bounds::limits(input.policy, input.worker_capacity);
    let timing_model = timing.as_ref().map(|(_, (model, _))| *model);
    let (race_cap, oom_cap, verified_jobs, plateau) = if input.fixed_jobs.is_some() {
        (None, None, None, None)
    } else {
        let race_cap = input.profile.and_then(|p| p.race_cap);
        let oom_cap = input
            .profile
            .and_then(|profile| fit::oom_jobs_cap(profile, caps.memory_bytes, params));
        let evidence = timing.as_ref().map(|(_, (_, evidence))| evidence);
        let verified_jobs = match &timing {
            Some((Source::Current, (_, ev))) => ev.verified_jobs,
            _ => fit::verified_jobs(sources[0].samples(params))
                .or_else(|| evidence.and_then(|ev| ev.verified_jobs)),
        };
        (
            race_cap,
            oom_cap,
            verified_jobs,
            evidence.and_then(|ev| ev.plateau),
        )
    };
    let verified_cap = verified_jobs.map(|j| j.saturating_mul(params.verified_multiplier));
    let job_limits = [
        (Bind::PolicyJobsCap, input.policy.max_jobs),
        (Bind::RecipeJobsCap, input.maxjobs),
        (Bind::RaceCap, race_cap),
        (Bind::MemoryFailureJobsCap, oom_cap),
        (Bind::RetryJobsCap, input.retry_jobs_cap),
        (Bind::VerifiedJobsCap, verified_cap),
        (Bind::TimingPlateau, plateau),
    ];
    let cap = jobs::jobs_cap(caps.cpu_millis, &job_limits.map(|(_, cap)| cap));
    let cpu_pressure = pressure(input.load.cpu_pressure, params);
    let memory_pressure = pressure(input.load.memory_pressure, params);
    let mut chosen = None::<(u32, u64, f64)>;
    let mut without_floor = None::<(u32, f64)>;
    let mut memory_blocked = None;
    let (optimal, explored) = if let Some(fixed_jobs) = input.fixed_jobs {
        (fixed_jobs.min(cap), None)
    } else {
        let relative_tail = input.tail_seconds.min(input.max_tail_seconds) as f64
            / input.max_tail_seconds.max(1) as f64;
        let urgency = params.urgency_base + params.urgency_tail * relative_tail;
        let cpu_price = cpu_pressure
            / (input.load.capacity.cpu_millis.max(1) as f64 / MILLICORES_PER_CORE as f64);
        let memory_price = memory_pressure / input.load.capacity.memory_bytes.max(1) as f64;
        // A floor raises the grant after pricing; it cannot make a smaller rung
        // fit better, because it applies at every rung.
        let fits_memory = |jobs| memory.padded_quota(jobs) <= caps.memory_bytes;
        let cpu_shortfall = |jobs| {
            input
                .resource_floor
                .cpu_millis
                .saturating_sub(runtime_cpu(jobs, caps.cpu_millis))
        };

        for rung in jobs::rungs(cap) {
            if !fits_memory(rung) {
                // The padded memory prediction is nondecreasing in the rung.
                memory_blocked = Some(rung);
                break;
            }
            let cost = timing_model.map_or_else(
                || {
                    if rung <= params.default_jobs {
                        f64::from(params.default_jobs - rung)
                    } else {
                        f64::from(params.default_jobs) + f64::from(rung)
                    }
                },
                |model| {
                    let memory_cost = if memory_price == 0.0 {
                        0.0
                    } else {
                        memory_price * memory.peak(rung)
                    };
                    let rate = urgency + cpu_price * f64::from(rung) + memory_cost;
                    let duration = model.total_ms(rung);
                    if duration == 0.0 || rate == 0.0 {
                        0.0
                    } else {
                        duration * rate
                    }
                },
            );
            if without_floor.is_none_or(|(_, best_cost)| cost < best_cost) {
                without_floor = Some((rung, cost));
            }
            let shortfall = cpu_shortfall(rung);
            if chosen.is_none_or(|(_, best_shortfall, best_cost)| {
                (shortfall, cost) < (best_shortfall, best_cost)
            }) {
                chosen = Some((rung, shortfall, cost));
            }
        }
        let optimal = chosen.map_or(u32::from(cap > 0), |(jobs, _, _)| jobs);
        let explored = chosen
            .filter(|_| {
                timing_model.is_some()
                    && !input.critical
                    && plateau.is_none()
                    && race_cap.is_none()
                    && cpu_pressure.max(memory_pressure) < params.exploration_pressure
            })
            .and_then(|(jobs, shortfall, _)| {
                jobs::explore(jobs, cap, input.job_id, params.exploration_fraction, |j| {
                    fits_memory(j) && cpu_shortfall(j) <= shortfall
                })
            });
        (optimal, explored)
    };
    let jobs = explored.unwrap_or(optimal);
    let at = jobs.max(1);
    let cpu_limit_millis = runtime_cpu(jobs, caps.cpu_millis);
    let cpu_prediction = match timing_model {
        Some(model) if model.main_ms(at) > 0.0 => {
            let main_ms = model.main_ms(at);
            let parallelism = if model.cpu_ms.is_finite() {
                (model.cpu_ms / main_ms).min(f64::from(at))
            } else {
                f64::from(at)
            };
            bounds::ceil_bytes(parallelism * MILLICORES_PER_CORE as f64)
        }
        Some(_) => cpu_limit_millis,
        None => params.default_resources.cpu_millis,
    };
    let memory_prediction = memory
        .model
        .map_or(params.default_resources.memory_bytes, |curve| {
            bounds::ceil_bytes(curve.peak(at))
        });
    let base_memory = memory.padded_quota(at);
    let memory_quota = memory.with_floors(base_memory);
    let grant = ResourceGrant {
        jobs,
        cpu_limit_millis,
        charged: ResourceVector {
            cpu_millis: cpu_prediction
                .max(input.resource_floor.cpu_millis)
                .max(1)
                .min(cpu_limit_millis),
            memory_bytes: memory_quota.min(caps.memory_bytes),
            disk_bytes: disk_quota.min(caps.disk_bytes),
        },
    };
    let prediction = Prediction {
        memory_bytes: memory_prediction,
        disk_bytes: disk_prediction,
        duration_ms: timing_model
            .filter(|_| jobs > 0)
            .map(|model| bounds::ceil_bytes(model.total_ms(jobs))),
    };

    let mut conditions = Vec::new();
    if input.fixed_jobs.is_some() {
        conditions.push(Bind::FixedJobs);
    } else if timing_model.is_none() {
        conditions.push(Bind::StaticTiming);
    } else if chosen.is_some() {
        conditions.push(Bind::OptimizedCost);
    }
    if memory.model.is_none() {
        conditions.push(Bind::StaticMemory);
    } else if base_memory >= memory.learned_floor.max(memory.requested_floor)
        && base_memory <= caps.memory_bytes
    {
        let [variability, proportional, minimum] =
            memory.margins(memory.peak(at), memory.multiplier());
        conditions.push(if proportional >= variability.max(minimum) {
            Bind::MemoryProportionalMargin
        } else if minimum >= variability {
            Bind::MemoryMinimumMargin
        } else {
            Bind::MemoryVariabilityMargin
        });
    }
    if disk.is_none() {
        conditions.push(Bind::StaticDisk);
    }
    if memory.version_changed && base_memory > memory.base_quota(at, params.memory_multiplier) {
        conditions.push(Bind::VersionChange);
    }
    if memory.learned_floor > base_memory && memory.learned_floor >= memory.requested_floor {
        conditions.push(Bind::LearnedMemoryFloor);
    }
    if memory.requested_floor > base_memory.max(memory.learned_floor)
        || input.resource_floor.disk_bytes > disk_prediction
        || input.resource_floor.cpu_millis > cpu_prediction
        || without_floor.is_some_and(|(j, _)| j != optimal)
    {
        conditions.push(Bind::ResourceFloor);
    }
    let next = match input.fixed_jobs {
        Some(requested) => Some(requested),
        None if optimal == 0 => Some(1),
        None => jobs::next_rung(optimal),
    };
    if let Some(next) = next {
        for (reason, limit) in job_limits {
            if limit.is_some_and(|limit| limit == cap && next > limit) {
                conditions.push(reason);
            }
        }
        if cap == jobs::cpu_jobs_cap(caps.cpu_millis) && next > cap {
            conditions.push(Bind::CpuLimit);
        }
    }
    if memory_quota > caps.memory_bytes || next.is_some() && next == memory_blocked {
        conditions.push(Bind::MemoryLimit);
    }
    if disk_quota > caps.disk_bytes {
        conditions.push(Bind::DiskLimit);
    }
    if explored.is_some() {
        conditions.push(Bind::Exploration);
    }
    if jobs == 0 || caps.memory_bytes == 0 || caps.disk_bytes == 0 {
        conditions.push(Bind::NoCapacity);
    }

    PricedGrant {
        grant,
        prediction,
        decision: SizingDecision {
            inputs: json!({
                "job_id": input.job_id,
                "versrel": input.versrel,
                "load": {
                    "cpu_pressure": cpu_pressure,
                    "memory_pressure": memory_pressure,
                    "capacity": input.load.capacity,
                },
                "worker_capacity": input.worker_capacity,
                "policy": {
                    "max_jobs": input.policy.max_jobs,
                    "cap_cpu": input.policy.cap_cpu,
                    "cap_memory": input.policy.cap_memory,
                    "cap_disk": input.policy.cap_disk,
                },
                "sources": {
                    "timing": timing.as_ref().map_or(Source::Static, |(source, _)| *source).name(),
                    "memory": memory_source.name(),
                    "disk": disk.map_or(Source::Static, |(source, _)| source).name(),
                },
                "timing": timing_model.map(|model| json!({
                    "serial_ms": model.serial_ms,
                    "parallel_ms": model.parallel_ms,
                    "cpu_ms": model.cpu_ms,
                    "fixed_ms": model.fixed_ms,
                })),
                "memory": {
                    "curve": memory.model.map(MemoryCurve::snapshot),
                    "sigma": memory.sigma,
                    "learned_floor": memory.learned_floor,
                    "version_changed": memory.version_changed,
                },
                "disk_prediction": disk_prediction,
                "maxjobs": input.maxjobs,
                "fixed_jobs": input.fixed_jobs,
                "tail_seconds": input.tail_seconds,
                "max_tail_seconds": input.max_tail_seconds,
                "critical": input.critical,
                "resource_floor": input.resource_floor,
                "retry_jobs_cap": input.retry_jobs_cap,
                "race_cap": race_cap,
                "oom_jobs_cap": oom_cap,
                "verified_jobs": verified_jobs,
                "plateau": plateau,
                "params": params,
            }),
            reasons: conditions
                .iter()
                .map(|reason| reason.reason().into())
                .collect(),
        },
        conditions,
    }
}
