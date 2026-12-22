use std::collections::{BTreeMap, BTreeSet};

use obsr_model::types::{BuildOutcome, FailureClass, ProfileSample, ResourceProfile};

use crate::{
    SizingParams,
    bounds::{bytes_as_upper_bound, ceil_bytes},
    retry::grow,
};

/// Version of the fitting algorithm persisted in each resource profile.
pub const MODEL_VERSION: i32 = 2;

/// Fits a resource profile from completed attempts in oldest-to-newest order.
#[must_use]
pub fn fit(samples: &[ProfileSample]) -> ResourceProfile {
    fit_with_params(samples, &SizingParams::default())
}

/// Fits a profile using configured weights, drift thresholds, and retention.
///
/// Attempts must be ordered oldest to newest. The returned profile retains the
/// entire recent window so that censored evidence can be recomputed and expire.
#[must_use]
pub fn fit_with_params(samples: &[ProfileSample], params: &SizingParams) -> ResourceProfile {
    let recent = window(samples, params);
    let current = after_drift(recent, params);
    let memory = memory_line(current, params);
    let timing = timing_line(current, params);
    let disk_estimate = current
        .iter()
        .filter(|sample| {
            matches!(
                sample.outcome,
                BuildOutcome::Succeeded | BuildOutcome::Failed
            ) && !disk_exhausted(sample)
        })
        .filter_map(|sample| sample.disk_peak)
        .max()
        .map(|peak| {
            (peak as f64 * params.disk_multiplier + params.disk_padding_bytes as f64)
                .min(u64::MAX as f64)
        });

    // Censored failures are not peak observations. Carry the escalation into
    // the next build instead of resetting when this job's retry budget ends.
    let disk_floor = recent
        .iter()
        .filter(|sample| disk_exhausted(sample))
        .filter_map(|sample| {
            let from_grant = sample.grant.map(|grant| {
                grow(
                    grant.charged.disk_bytes,
                    params.disk_retry_percent,
                    u64::MAX,
                )
            });
            from_grant.max(sample.disk_peak)
        })
        .max()
        .map(bytes_as_upper_bound);
    let disk_bound = match (disk_estimate, disk_floor) {
        (Some(estimate), Some(floor)) => Some(estimate.max(floor)),
        (estimate, floor) => estimate.or(floor),
    };

    ResourceProfile {
        model_version: MODEL_VERSION,
        samples: recent.to_vec(),
        serial_ms: timing.map(|line| line.intercept),
        parallel_ms: timing.map(|line| line.slope),
        mem_base: memory.map(|line| line.intercept),
        mem_per_job: memory.map(|line| line.slope),
        disk_bound,
        mem_floor: memory_floor(recent, params),
        race_cap: race_cap(recent, params),
        confidence: None,
    }
}

pub(crate) fn version(versrel: &str) -> &str {
    versrel
        .rsplit_once('-')
        .map_or(versrel, |(version, _)| version)
}

#[derive(Debug, Default)]
pub(crate) struct TimingEvidence {
    pub(crate) cpu_ms: Option<f64>,
    pub(crate) fixed_ms: f64,
    pub(crate) recent_jobs: Option<u32>,
    pub(crate) plateau: Option<u32>,
    pub(crate) verified_jobs: Option<u32>,
}

#[derive(Clone, Copy)]
pub(crate) enum TimingScope {
    Duration,
    Price,
}

pub(crate) fn timing_evidence(
    current: &[ProfileSample],
    params: &SizingParams,
    scope: TimingScope,
) -> TimingEvidence {
    let mut evidence = TimingEvidence::default();
    let (mut cpu, mut setup, mut post) = (Mean::default(), Mean::default(), Mean::default());
    let mut by_jobs = BTreeMap::<u32, Mean>::new();
    for (sample, weight) in weighted(current, params.sample_decay) {
        let Some(jobs) = successful_jobs(sample) else {
            continue;
        };
        evidence.recent_jobs.get_or_insert(jobs);
        cpu.push(sample.main_cpu_ms, weight);
        setup.push(sample.setup_ms, weight);
        post.push(sample.post_ms, weight);
        if matches!(scope, TimingScope::Price) {
            evidence.verified_jobs = evidence.verified_jobs.max(Some(jobs));
            if let Some(wall) = wall(sample) {
                by_jobs.entry(jobs).or_default().push(Some(wall), weight);
            }
        }
    }
    evidence.cpu_ms = (cpu.weight > 0.0).then_some(cpu.value);
    evidence.fixed_ms = setup.value + post.value;
    if let Some((&highest, _)) = by_jobs.last_key_value() {
        let fastest = by_jobs
            .values()
            .map(|mean| mean.value)
            .fold(f64::INFINITY, f64::min);
        evidence.plateau = by_jobs
            .range(..highest)
            .find(|(_, mean)| mean.value <= fastest * (1.0 + params.platform_fraction))
            .map(|(&jobs, _)| jobs);
    }
    evidence
}

pub(crate) fn memory_anchor(
    current: &[ProfileSample],
    params: &SizingParams,
) -> Option<(u32, f64)> {
    let mut points = memory_points(current, params.sample_decay);
    let ((anchor, bytes), weight) = points.next()?;
    let mut mean = Mean::default();
    mean.push(Some(bytes), weight);
    for ((jobs, bytes), weight) in points {
        if jobs != anchor {
            return None;
        }
        mean.push(Some(bytes), weight);
    }
    Some((anchor, mean.value))
}

pub(crate) fn memory_sigma(
    profile: &ResourceProfile,
    current: &[ProfileSample],
    params: &SizingParams,
) -> f64 {
    let (Some(intercept), Some(slope)) = (profile.mem_base, profile.mem_per_job) else {
        return 0.0;
    };
    if !(intercept.is_finite() && slope.is_finite() && intercept >= 0.0 && slope >= 0.0) {
        return 0.0;
    }
    let line = Line { intercept, slope };
    let mut squared_residual = Mean::default();
    for ((jobs, bytes), weight) in memory_points(current, params.sample_decay) {
        let error = bytes as f64 - line.at(f64::from(jobs));
        squared_residual.add(error * error, weight);
    }
    crate::bounds::nonnegative(squared_residual.value.sqrt())
}

pub(crate) fn fitted_samples<'a>(
    profile: &'a ResourceProfile,
    params: &SizingParams,
) -> &'a [ProfileSample] {
    after_drift(window(&profile.samples, params), params)
}

pub(crate) fn verified_jobs(current: &[ProfileSample]) -> Option<u32> {
    current.iter().filter_map(successful_jobs).max()
}

fn window<'a>(samples: &'a [ProfileSample], params: &SizingParams) -> &'a [ProfileSample] {
    &samples[samples.len().saturating_sub(params.sample_window)..]
}

fn weighted(samples: &[ProfileSample], decay: f64) -> impl Iterator<Item = (&ProfileSample, f64)> {
    samples.iter().rev().scan(1.0, move |weight, sample| {
        let current = *weight;
        *weight *= decay;
        (current > 0.0).then_some((sample, current))
    })
}

fn oom(sample: &ProfileSample) -> bool {
    matches!(
        sample.failure_class,
        Some(FailureClass::MemoryStrong | FailureClass::MemoryWeak)
    ) || sample.oom_kills.is_some_and(|kills| kills > 0)
}

fn disk_exhausted(sample: &ProfileSample) -> bool {
    sample.outcome == BuildOutcome::Failed
        && matches!(
            sample.failure_class,
            Some(FailureClass::DiskStrong | FailureClass::DiskWeak)
        )
}

pub(crate) fn oom_jobs_cap(
    profile: &ResourceProfile,
    current_limit: u64,
    params: &SizingParams,
) -> Option<u32> {
    // This quote cannot offer more memory than the attempt that failed.
    window(&profile.samples, params)
        .iter()
        .filter(|sample| sample.outcome == BuildOutcome::Failed && oom(sample))
        .filter_map(|sample| sample.grant)
        .filter(|grant| grant.jobs > 1 && grant.charged.memory_bytes >= current_limit)
        .map(|grant| grant.jobs - 1)
        .min()
}

fn successful_jobs(sample: &ProfileSample) -> Option<u32> {
    if sample.outcome == BuildOutcome::Succeeded && !oom(sample) {
        sample
            .grant
            .map(|grant| grant.jobs)
            .filter(|&jobs| jobs > 0)
    } else {
        None
    }
}

fn wall(sample: &ProfileSample) -> Option<u64> {
    sample.main_wall_ms.filter(|&wall| wall > 0)
}

fn memory_points(samples: &[ProfileSample], decay: f64) -> impl Iterator<Item = ((u32, u64), f64)> {
    weighted(samples, decay).filter_map(|(sample, weight)| {
        Some(((successful_jobs(sample)?, sample.working_set_peak?), weight))
    })
}

#[derive(Clone, Copy, Debug)]
struct Line {
    intercept: f64,
    slope: f64,
}

impl Line {
    fn at(self, x: f64) -> f64 {
        self.intercept + self.slope * x
    }
}

#[derive(Clone, Copy, Default)]
struct Mean {
    value: f64,
    weight: f64,
}

impl Mean {
    fn push(&mut self, value: Option<u64>, weight: f64) {
        if let Some(value) = value {
            self.add(value as f64, weight);
        }
    }

    fn add(&mut self, value: f64, weight: f64) {
        self.weight += weight;
        self.value += (value - self.value) * (weight / self.weight);
    }
}

#[derive(Clone, Copy, Default)]
struct Regression {
    weight: f64,
    mean_x: f64,
    mean_y: f64,
    variance_x: f64,
    covariance: f64,
}

impl Regression {
    fn add(&mut self, x: f64, y: f64, weight: f64) {
        // Center as we go to avoid subtracting nearly equal raw moments.
        let dx = x - self.mean_x;
        let dy = y - self.mean_y;
        let previous_weight = self.weight;
        self.weight += weight;
        let fraction = weight / self.weight;
        self.mean_x += fraction * dx;
        self.mean_y += fraction * dy;
        let other_weight = previous_weight * fraction;
        self.variance_x += other_weight * dx * dx;
        self.covariance += other_weight * dx * dy;
    }

    fn nonnegative_line(&self) -> Line {
        if self.variance_x <= 0.0 || self.covariance <= 0.0 {
            return Line {
                intercept: self.mean_y,
                slope: 0.0,
            };
        }
        let slope = self.covariance / self.variance_x;
        let intercept = self.mean_y - slope * self.mean_x;
        if intercept >= 0.0 {
            return Line { intercept, slope };
        }
        // The intercept bound is active. Refit the slope through the origin,
        // rather than clipping the intercept of the unconstrained line.
        let sum_xy = self.covariance + self.weight * self.mean_x * self.mean_y;
        let sum_xx = self.variance_x + self.weight * self.mean_x * self.mean_x;
        Line {
            intercept: 0.0,
            slope: sum_xy / sum_xx,
        }
    }
}

#[derive(Default)]
struct JobRange {
    min: Option<u32>,
    max: Option<u32>,
}

impl JobRange {
    fn add(&mut self, jobs: u32) {
        self.min = Some(self.min.map_or(jobs, |min| min.min(jobs)));
        self.max = Some(self.max.map_or(jobs, |max| max.max(jobs)));
    }

    fn single(&self) -> Option<u32> {
        self.min.filter(|_| self.min == self.max)
    }
}

fn memory_line(samples: &[ProfileSample], params: &SizingParams) -> Option<Line> {
    let mut regression = Regression::default();
    let mut range = JobRange::default();
    for ((jobs, bytes), weight) in memory_points(samples, params.sample_decay) {
        regression.add(f64::from(jobs), bytes as f64, weight);
        range.add(jobs);
    }
    if let Some(jobs) = range.single() {
        let anchor = regression.mean_y;
        let jobs = f64::from(jobs);
        // Pin the nominal line at the anchor. Pricing uses the larger
        // prior above it and keeps memory unchanged below it.
        let slope = (params.prior_slope_bytes as f64).min(anchor / jobs);
        Some(Line {
            intercept: (anchor - slope * jobs).max(0.0),
            slope,
        })
    } else {
        range.max.map(|_| regression.nonnegative_line())
    }
}

fn timing_line(samples: &[ProfileSample], params: &SizingParams) -> Option<Line> {
    let mut regression = Regression::default();
    let mut range = JobRange::default();
    let mut paired_cpu = Mean::default();
    let mut paired_wall = Mean::default();
    for (sample, weight) in weighted(samples, params.sample_decay) {
        let Some(jobs) = successful_jobs(sample) else {
            continue;
        };
        if let Some(wall) = wall(sample) {
            regression.add(1.0 / f64::from(jobs), wall as f64, weight);
            range.add(jobs);
            if let Some(cpu) = sample.main_cpu_ms {
                paired_cpu.push(Some(cpu), weight);
                paired_wall.push(Some(wall), weight);
            }
        }
    }
    if let Some(jobs) = range.single() {
        (paired_cpu.weight > 0.0).then(|| invert(jobs, paired_wall.value, paired_cpu.value))
    } else {
        range.max.map(|_| regression.nonnegative_line())
    }
}

fn invert(jobs: u32, wall: f64, cpu: f64) -> Line {
    let jobs = f64::from(jobs);
    let slope = if jobs > 1.0 {
        ((cpu - wall) * jobs / (jobs - 1.0)).clamp(0.0, wall * jobs)
    } else {
        // A serial observation alone does not verify any parallel speedup.
        0.0
    };
    Line {
        intercept: (wall - slope / jobs).max(0.0),
        slope,
    }
}

fn after_drift<'a>(samples: &'a [ProfileSample], params: &SizingParams) -> &'a [ProfileSample] {
    let mut start = 0;
    let mut rolling = DriftBaseline::default();
    let mut pending = None;
    for (index, sample) in samples.iter().enumerate() {
        // Freeze the reference before the first outlier so that a sustained
        // shift cannot train away the second outlier before it is detected.
        let baseline = pending
            .as_ref()
            .map_or(&rolling, |(_, _, baseline)| baseline);
        let jobs = successful_jobs(sample);
        match jobs.and_then(|jobs| baseline.outlier(sample, jobs, params.drift_fraction)) {
            Some(true) => {
                let (first, count, _) = pending.get_or_insert((index, 0, rolling));
                *count += 1;
                if *count >= params.drift_samples {
                    start = *first;
                    pending = None;
                    rolling = DriftBaseline::default();
                    for observation in &samples[start..index] {
                        rolling.observe(
                            observation,
                            successful_jobs(observation),
                            params.sample_decay,
                        );
                    }
                }
            }
            Some(false) => pending = None,
            // Missing/unidentifiable measurements are not inliers or outliers.
            None => {}
        }
        rolling.observe(sample, jobs, params.sample_decay);
    }
    &samples[start..]
}

#[derive(Clone, Copy, Default)]
struct DriftBaseline {
    cpu: Mean,
    memory: Regression,
}

impl DriftBaseline {
    fn observe(&mut self, sample: &ProfileSample, jobs: Option<u32>, decay: f64) {
        // Aging all earlier weights does not change their weighted means.
        self.cpu.weight *= decay;
        self.memory.weight *= decay;
        self.memory.variance_x *= decay;
        self.memory.covariance *= decay;
        if let Some(jobs) = jobs {
            self.cpu.push(sample.main_cpu_ms, 1.0);
            if let Some(bytes) = sample.working_set_peak {
                self.memory.add(f64::from(jobs), bytes as f64, 1.0);
            }
        }
    }

    fn outlier(&self, sample: &ProfileSample, jobs: u32, fraction: f64) -> Option<bool> {
        let differs =
            |actual: u64, estimate: f64| (actual as f64 - estimate).abs() > estimate * fraction;
        let mut comparable = false;
        if let Some(actual) = sample.main_cpu_ms.filter(|_| self.cpu.weight > 0.0) {
            if differs(actual, self.cpu.value) {
                return Some(true);
            }
            comparable = true;
        }
        if let Some(actual) = sample.working_set_peak.filter(|_| self.memory.weight > 0.0) {
            let jobs = f64::from(jobs);
            if self.memory.variance_x > 0.0 {
                return Some(differs(actual, self.memory.nonnegative_line().at(jobs)));
            }
            // A change in -j is not drift evidence until we've learned the slope.
            if self.memory.mean_x == jobs {
                return Some(differs(actual, self.memory.mean_y));
            }
        }
        comparable.then_some(false)
    }
}

fn memory_floor(samples: &[ProfileSample], params: &SizingParams) -> Option<u64> {
    let mut floor = None;
    let mut failed_grant = 0;
    let mut successes = 0;
    for sample in samples {
        if oom(sample) {
            let charged = sample.grant.map(|grant| grant.charged.memory_bytes);
            let bound = charged
                .map(|bytes| bytes.saturating_add(1))
                .max(sample.working_set_peak);
            floor = floor.max(bound);
            failed_grant = failed_grant.max(charged.unwrap_or(0));
            successes = 0;
        } else if let Some(current) = floor {
            if sample.outcome == BuildOutcome::Succeeded
                && sample
                    .grant
                    .is_some_and(|grant| grant.charged.memory_bytes > failed_grant)
            {
                successes += 1;
                if successes >= params.floor_successes {
                    // Round up to keep a conservative integer bound, but
                    // still allow decay below one rounding unit.
                    floor = Some(
                        ceil_bytes(current as f64 * params.floor_decay)
                            .min(current.saturating_sub(1)),
                    )
                    .filter(|&bound| bound > 0);
                    successes = 0;
                }
            } else {
                successes = 0;
            }
        }
    }
    floor
}

fn race_cap(samples: &[ProfileSample], params: &SizingParams) -> Option<u32> {
    let mut confirmed_jobs = BTreeSet::new();
    let mut cap = u32::MAX;
    for (index, success) in samples.iter().enumerate() {
        let Some(jobs) = successful_jobs(success) else {
            continue;
        };
        let Some(failed_attempt) = success.attempt.checked_sub(1) else {
            continue;
        };
        let previous = samples[..index]
            .iter()
            .rev()
            .find(|sample| sample.job_id == success.job_id && sample.attempt == failed_attempt);
        if previous.is_some_and(|failure| {
            failure.outcome == BuildOutcome::Failed
                && failure.failure_class == Some(FailureClass::SuspectedRace)
                && failure.grant.is_some_and(|grant| grant.jobs > jobs)
        }) {
            confirmed_jobs.insert(success.job_id);
            cap = cap.min(jobs);
        }
    }
    (confirmed_jobs.len() >= params.race_confirmations).then_some(cap)
}

#[cfg(kani)]
mod verification;
