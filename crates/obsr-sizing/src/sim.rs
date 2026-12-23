//! Deterministic, in-memory replay of a target pool under static and adaptive sizing.

use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};

use obsr_model::types::{
    BuildOutcome, EffectivePolicy, ExecutionClass, FailureClass, ProfileSample, ResourceGrant,
    ResourceProfile, ResourceVector, RetryState,
};
use serde::{Deserialize, Serialize};

use crate::{
    ClusterLoad, ColdStart, PriceInput, RetryDimensions, RetryInput, SizingParams,
    fit::fit_with_params,
    packing::{self, Candidate, Selection, Window, packing_score},
    price, retry,
};

const CANDIDATE_LIMIT: usize = 64;
const OVERDUE_REMAINING_MS: u64 = 60_000;

/// Input for a replay of one target pool; every job is offered to both modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workload {
    /// Pool name used by policy admission, when specified.
    pub pool: Option<String>,
    /// Available workers, in stable order for placement ties.
    pub workers: Vec<Worker>,
    /// Jobs; arrival ties are broken by job ID, then input order.
    pub jobs: Vec<Job>,
    /// Overall attempt limit for adaptive retries. Values at or below one disable retries.
    #[serde(default = "default_max_attempts")]
    pub max_attempts: i32,
}

fn default_max_attempts() -> i32 {
    // One initial attempt and the RFC default of three resource retries.
    4
}

/// Capacity and admission attributes of a synthetic worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Worker {
    /// Total capacity available to build charges.
    pub capacity: ResourceVector,
    /// Isolation technology provided by this worker.
    pub execution_class: ExecutionClass,
    /// Capabilities provided by this worker.
    #[serde(default)]
    pub capabilities: BTreeSet<String>,
}

/// One job in the shared workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    /// Build ID supplied to the pricing engine.
    pub job_id: i64,
    /// Full profile key; use distinct keys for different packages, repos, and architectures.
    pub package: String,
    /// Recipe format recorded in telemetry.
    pub recipe_type: String,
    /// Version and release, if known.
    pub versrel: Option<String>,
    /// Arrival relative to the workload epoch, in milliseconds.
    pub arrival_ms: u64,
    /// Scheduler fairness tier; higher tiers dispatch first in adaptive mode.
    #[serde(default)]
    pub tier: u64,
    /// Estimated remaining dependency-chain length used by adaptive sizing and packing.
    #[serde(default)]
    pub tail_seconds: u64,
    /// Baseline grant before hard policy limits. Also proxies unpriced queue demand in both modes.
    pub static_grant: ResourceGrant,
    /// Restrictions shared by both modes.
    #[serde(default)]
    pub policy: EffectivePolicy,
    /// Recipe parallelism ceiling, if specified separately from policy.
    pub maxjobs: Option<u32>,
    /// Actual build requirements, hidden from pricing until completion.
    pub curve: BuildCurve,
}

/// True requirements for one job, independent of how it is sized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildCurve {
    /// Working-set bytes independent of parallelism.
    pub memory_base_bytes: u64,
    /// Additional working-set bytes for each build job.
    pub memory_per_job_bytes: u64,
    /// Peak disk bytes independent of parallelism.
    pub disk_base_bytes: u64,
    /// Additional peak disk bytes for each build job.
    pub disk_per_job_bytes: u64,
    /// Serial work in core-milliseconds.
    pub serial_ms: u64,
    /// Parallelizable work in core-milliseconds.
    pub parallel_ms: u64,
    /// If set, attempts above this parallelism report a suspected race.
    pub race_above_jobs: Option<u32>,
}

/// Side-by-side results for the same input work.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Comparison {
    /// Static grants with no adaptive retries.
    pub baseline: Run,
    /// Learned grants with production resource retries.
    pub adaptive: Run,
    /// Fraction of baseline makespan saved, negative if adaptive is slower.
    /// Unknown unless both modes successfully complete the full workload and baseline time is positive.
    pub makespan_improvement: Option<f64>,
}

/// Metrics and observable outcomes for one sizing mode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    /// RFC §9.2 metrics for this pool and mode.
    pub metrics: Metrics,
    /// One terminal record per input job, in input order.
    pub jobs: Vec<JobResult>,
    /// Every actual reservation, in dispatch order.
    pub attempts: Vec<Attempt>,
}

/// RFC §9.2 metrics for one run. Rates are fractions rather than percentages.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Metrics {
    /// Offered jobs, including jobs that could not be placed.
    pub total_jobs: usize,
    /// Jobs with a completed first attempt and therefore a sample.
    pub sampled_builds: usize,
    /// Milliseconds between first and last first-attempt sample completions; unknown with no samples.
    pub sample_span_ms: Option<u128>,
    /// First attempts in the memory-coverage denominator.
    pub memory_samples: usize,
    /// First attempts whose memory grant covers the true curve, including true use on simulated OOM.
    pub memory_covered: usize,
    /// Coverage over `memory_samples`; unknown when there are none.
    pub memory_coverage: Option<f64>,
    /// First attempts with positive true memory use.
    pub memory_ratio_samples: usize,
    /// Median first-attempt grant/true-memory ratio; unknown without a positive observation.
    pub median_memory_ratio: Option<f64>,
    /// Milliseconds from the first arrival to the last terminal outcome; unknown for an empty workload.
    pub makespan_ms: Option<u128>,
    /// Longest continuous ready-queue wait, including retries, in milliseconds.
    #[serde(default)]
    pub longest_queued_ms: u128,
    /// First attempts which exhausted their memory limit.
    pub first_attempt_ooms: usize,
    /// Synthetic OOMs are known strong events; the denominator is `sampled_builds`.
    pub first_attempt_oom_rate: Option<f64>,
    /// Jobs that produced successful artifacts, including after a retry.
    pub succeeded_jobs: usize,
}

/// Terminal status of an input job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobResult {
    /// ID from the input workload.
    pub job_id: i64,
    /// Virtual time of the final result.
    pub finished_ms: u128,
    /// Why the job did not succeed, or `None` when artifacts were produced.
    pub failure: Option<JobFailure>,
}

/// Why a job could not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobFailure {
    /// No admission-compatible placement was possible.
    Unplaceable,
    /// An actual attempt failed and was not retried again.
    AttemptFailed(FailureClass),
}

/// One reservation on a worker from `started_ms` (inclusive) to `finished_ms` (exclusive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    /// Index of the job within the workload.
    pub job: usize,
    /// Attempt number, starting at one.
    pub attempt: i32,
    /// Index of the worker within the workload.
    pub worker: usize,
    /// Virtual dispatch time.
    pub started_ms: u128,
    /// Virtual completion time.
    pub finished_ms: u128,
    /// Grant reserved for this attempt.
    pub grant: ResourceGrant,
    /// Simulated failure, if any.
    pub failure: Option<FailureClass>,
    /// Uncensored true working-set bytes at this parallelism.
    pub true_memory_bytes: u128,
    /// Uncensored true disk bytes at this parallelism.
    pub true_disk_bytes: u128,
}

/// Compare two runs without using I/O, a clock, or any external source of randomness.
///
/// Static sizing uses FIFO with opportunistic backfill. Adaptive sizing uses fairness tiers,
/// packing and one starvation reservation per pool, with profiles learned from completed attempts.
/// Both modes use the same input curves to determine actual outcomes and completion times.
#[must_use]
pub fn replay(workload: &Workload, params: &SizingParams) -> Comparison {
    let mut arrivals: Vec<_> = (0..workload.jobs.len()).collect();
    arrivals.sort_unstable_by_key(|&i| {
        let job = &workload.jobs[i];
        (job.arrival_ms, job.job_id, i)
    });
    let baseline = Simulation::new(workload, params, Mode::Static).run(&arrivals);
    let adaptive = Simulation::new(workload, params, Mode::Adaptive).run(&arrivals);
    let makespan_improvement = match (baseline.metrics.makespan_ms, adaptive.metrics.makespan_ms) {
        (Some(before), Some(after))
            if before != 0
                && baseline.metrics.succeeded_jobs == workload.jobs.len()
                && adaptive.metrics.succeeded_jobs == workload.jobs.len() =>
        {
            Some(1.0 - after as f64 / before as f64)
        }
        _ => None,
    };

    Comparison {
        baseline,
        adaptive,
        makespan_improvement,
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Static,
    Adaptive,
}

#[derive(Clone, Copy)]
enum NextAttempt {
    First,
    Retry {
        previous: ResourceGrant,
        failure: FailureClass,
        state: RetryState,
        completed: i32,
    },
}

struct Pending {
    job: usize,
    next: NextAttempt,
    ready_ms: u128,
}

#[derive(Clone, Copy)]
struct Placement {
    worker: usize,
    grant: ResourceGrant,
    retry_state: RetryState,
    duration_ms: Option<u64>,
}

enum Search {
    Ready(Placement),
    Blocked,
    Failed(JobFailure),
}

#[derive(Clone, Copy)]
struct Hold {
    job: usize,
    worker: usize,
    starts_at: u128,
    expires_at: u128,
}

enum Decision {
    Dispatch(Placement),
    Reserve(Hold),
}

struct RunningAttempt {
    retry_state: RetryState,
    predicted_duration_ms: Option<u64>,
}

struct Simulation<'workload, 'params> {
    workload: &'workload Workload,
    params: &'params SizingParams,
    mode: Mode,
    free: Vec<ResourceVector>,
    installed: Totals,
    running: Totals,
    requested: Totals,
    profiles: BTreeMap<&'workload str, ResourceProfile>,
    ready: VecDeque<Pending>,
    ready_tails: BTreeMap<u64, usize>,
    hold: Option<Hold>,
    completions: BTreeMap<(u128, usize), RunningAttempt>,
    attempts: Vec<Attempt>,
    results: Vec<Option<JobResult>>,
    longest_queued_ms: u128,
}

impl<'workload, 'params> Simulation<'workload, 'params> {
    fn new(workload: &'workload Workload, params: &'params SizingParams, mode: Mode) -> Self {
        let mut installed = Totals::default();
        let free = workload
            .workers
            .iter()
            .map(|worker| {
                installed.add(worker.capacity);
                worker.capacity
            })
            .collect();
        Self {
            workload,
            params,
            mode,
            free,
            installed,
            running: Totals::default(),
            requested: Totals::default(),
            profiles: BTreeMap::new(),
            ready: VecDeque::new(),
            ready_tails: BTreeMap::new(),
            hold: None,
            completions: BTreeMap::new(),
            attempts: Vec::with_capacity(workload.jobs.len()),
            results: vec![None; workload.jobs.len()],
            longest_queued_ms: 0,
        }
    }

    fn run(mut self, arrivals: &[usize]) -> Run {
        let mut arrivals = arrivals.iter().copied().peekable();
        let mut now = 0;
        loop {
            let arrival = arrivals
                .peek()
                .map(|&i| u128::from(self.workload.jobs[i].arrival_ms));
            let completion = self
                .completions
                .first_key_value()
                .map(|(&(time, _), _)| time);
            let Some(next) = arrival
                .into_iter()
                .chain(completion)
                .chain(self.next_packing_event(now))
                .min()
            else {
                break;
            };
            now = next;

            // Release all grants and learn all completed samples before pricing at this time.
            while let Some((&(time, _), _)) = self.completions.first_key_value()
                && time == now
            {
                let ((_, index), running) = self
                    .completions
                    .pop_first()
                    .expect("completion queue has an event at the current time");
                self.complete(index, running.retry_state);
            }
            while let Some(job) =
                arrivals.next_if(|&i| u128::from(self.workload.jobs[i].arrival_ms) == now)
            {
                self.enqueue(Pending {
                    job,
                    next: NextAttempt::First,
                    ready_ms: now,
                });
            }
            match self.mode {
                Mode::Static => self.dispatch_static(now),
                Mode::Adaptive => self.dispatch_adaptive(now),
            }
        }

        let jobs: Vec<_> = self
            .results
            .into_iter()
            .map(|job| job.expect("replay must terminate every offered job"))
            .collect();
        Run {
            metrics: metrics(self.workload, &self.attempts, &jobs, self.longest_queued_ms),
            jobs,
            attempts: self.attempts,
        }
    }

    fn enqueue(&mut self, pending: Pending) {
        self.requested.add(self.demand(&pending));
        match self.mode {
            Mode::Static => self.ready.push_back(pending),
            Mode::Adaptive => {
                let job = &self.workload.jobs[pending.job];
                *self.ready_tails.entry(job.tail_seconds).or_default() += 1;
                let index = self
                    .ready
                    .partition_point(|queued| self.workload.jobs[queued.job].tier >= job.tier);
                self.ready.insert(index, pending);
            }
        }
    }

    fn dequeue(&mut self, now: u128, pending: &Pending) {
        self.requested.remove(self.demand(pending));
        self.longest_queued_ms = self.longest_queued_ms.max(now - pending.ready_ms);
        if matches!(self.mode, Mode::Adaptive) {
            let tail = self.workload.jobs[pending.job].tail_seconds;
            if let Entry::Occupied(mut count) = self.ready_tails.entry(tail) {
                *count.get_mut() -= 1;
                if *count.get() == 0 {
                    count.remove();
                }
            }
            if self.hold.is_some_and(|hold| hold.job == pending.job) {
                self.hold = None;
            }
        }
    }

    fn demand(&self, pending: &Pending) -> ResourceVector {
        match pending.next {
            NextAttempt::First => static_grant(&self.workload.jobs[pending.job]).charged,
            NextAttempt::Retry { previous, .. } => previous.charged,
        }
    }

    fn dispatch_static(&mut self, now: u128) {
        // Try each ready job once. A blocked job keeps its position ahead of later arrivals,
        // but does not prevent another job from using resources that would otherwise sit idle.
        for _ in 0..self.ready.len() {
            let Some(pending) = self.ready.pop_front() else {
                break;
            };
            match self.place_static(&pending) {
                Search::Ready(placement) => {
                    self.dequeue(now, &pending);
                    self.start(now, pending, placement);
                }
                Search::Blocked => self.ready.push_back(pending),
                Search::Failed(failure) => {
                    self.dequeue(now, &pending);
                    self.finish(pending.job, now, Some(failure));
                }
            }
        }
    }

    fn place_static(&self, pending: &Pending) -> Search {
        let mut best = None;
        let mut fits_when_idle = false;
        for (worker_idx, (worker, &free)) in
            self.workload.workers.iter().zip(&self.free).enumerate()
        {
            let Some(placement) = self.quote(pending, worker_idx, None) else {
                continue;
            };
            let Some(score) = packing_score(placement.grant.charged, free, worker.capacity) else {
                fits_when_idle = true;
                continue;
            };
            if best
                .as_ref()
                .is_none_or(|(best_score, _)| score > *best_score)
            {
                best = Some((score, placement));
            }
        }
        if let Some((_, placement)) = best {
            return Search::Ready(placement);
        }
        if fits_when_idle {
            // At least one otherwise eligible worker is busy and will generate a completion event.
            return Search::Blocked;
        }
        Search::Failed(pending.failure())
    }

    fn quote(
        &self,
        pending: &Pending,
        worker: usize,
        pricing: Option<(ClusterLoad, u64)>,
    ) -> Option<Placement> {
        let job = &self.workload.jobs[pending.job];
        let target = &self.workload.workers[worker];
        if !admits(self.workload, target, &job.policy) {
            return None;
        }
        let (grant, retry_state, duration_ms) = match (pending.next, pricing) {
            (NextAttempt::First, None) => (static_grant(job), RetryState::default(), None),
            (NextAttempt::First, Some((load, max_tail_seconds))) => {
                let priced = price(
                    PriceInput {
                        job_id: job.job_id,
                        profile: self.profiles.get(job.package.as_str()),
                        cold_start: ColdStart::default(),
                        versrel: job.versrel.as_deref(),
                        load,
                        worker_capacity: target.capacity,
                        policy: &job.policy,
                        maxjobs: job.maxjobs,
                        fixed_jobs: None,
                        tail_seconds: job.tail_seconds,
                        max_tail_seconds,
                        critical: job.tail_seconds > 0 && job.tail_seconds == max_tail_seconds,
                        resource_floor: ResourceVector::default(),
                        retry_jobs_cap: None,
                    },
                    self.params,
                );
                if !priced.is_dispatchable() {
                    return None;
                }
                (
                    priced.grant,
                    RetryState::default(),
                    priced.prediction.duration_ms,
                )
            }
            (
                NextAttempt::Retry {
                    previous,
                    failure,
                    state,
                    completed,
                },
                _,
            ) => {
                let retried = retry(
                    RetryInput {
                        previous,
                        failure,
                        policy: &job.policy,
                        worker_capacity: target.capacity,
                        dimensions: RetryDimensions::ALL,
                        state,
                        attempt: completed,
                        max_attempts: self.workload.max_attempts,
                    },
                    self.params,
                )
                .ok()?;
                // A retry uses the retry kernel's grant, rather than a fresh priced prediction.
                (retried.grant, retried.state, None)
            }
        };
        (grant.jobs != 0
            && grant.cpu_limit_millis != 0
            && grant.charged.cpu_millis != 0
            && grant.charged.memory_bytes != 0
            && grant.charged.disk_bytes != 0
            && fits(grant.charged, target.capacity))
        .then_some(Placement {
            worker,
            grant,
            retry_state,
            duration_ms,
        })
    }

    fn next_packing_event(&self, now: u128) -> Option<u128> {
        if matches!(self.mode, Mode::Static) {
            return None;
        }
        if let Some(hold) = self.hold {
            return Some(hold.expires_at);
        }
        let wait_ms = u128::from(self.params.starvation_wait_seconds) * 1000;
        self.ready
            .iter()
            .take(CANDIDATE_LIMIT)
            .map(|pending| pending.ready_ms + wait_ms)
            .filter(|&eligible_at| eligible_at > now)
            .min()
    }

    fn dispatch_adaptive(&mut self, now: u128) {
        if self.ready.is_empty() {
            return;
        }
        let expired = self.hold.filter(|hold| hold.expires_at <= now);
        if expired.is_some() {
            self.hold = None;
        }
        let mut menus = vec![Vec::new(); self.free.len()];
        let mut quotes = Vec::with_capacity(self.free.len());
        let mut candidates = Vec::new();
        let mut unplaceable = Vec::new();
        while !self.ready.is_empty() {
            let load = self.installed.load(self.running, self.requested);
            let max_tail = self
                .ready_tails
                .last_key_value()
                .map_or(0, |(&tail, _)| tail);
            let pricing = Some((load, max_tail));
            if let Some(hold) = self.hold {
                let index = self
                    .ready
                    .iter()
                    .position(|pending| pending.job == hold.job)
                    .expect("the reserved job stays ready until dispatch or failure");
                let pending = &self.ready[index];
                let placement = self.quote(pending, hold.worker, pricing);
                if let Some(placement) = placement
                    && fits(placement.grant.charged, self.free[hold.worker])
                {
                    self.start_queued(now, index, placement);
                    continue;
                }
                // Check placement even if the held job has fallen outside the candidate page.
                if placement.is_none()
                    && !(0..self.free.len()).any(|worker| {
                        worker != hold.worker && self.quote(pending, worker, pricing).is_some()
                    })
                {
                    let pending = self.remove_queued(now, index);
                    self.finish(pending.job, now, Some(pending.failure()));
                    continue;
                }
            }

            for menu in &mut menus {
                menu.clear();
            }
            for (index, pending) in self.ready.iter().take(CANDIDATE_LIMIT).enumerate() {
                let held_worker = self
                    .hold
                    .filter(|hold| hold.job == pending.job)
                    .map(|hold| hold.worker);
                quotes.clear();
                quotes.extend(
                    (0..self.free.len())
                        .filter(|&worker| Some(worker) != held_worker)
                        .filter_map(|worker| self.quote(pending, worker, pricing)),
                );
                if quotes.is_empty() {
                    // The held job may only be compatible with the worker checked above.
                    if held_worker.is_none() {
                        unplaceable.push(index);
                    }
                    continue;
                }
                // An idle-compatible worker must not reserve a job that can already run
                // elsewhere. With a hold, the kernel handles the backfill fence instead.
                let fits_somewhere = self.hold.is_none()
                    && quotes.len() > 1
                    && quotes
                        .iter()
                        .any(|quote| fits(quote.grant.charged, self.free[quote.worker]));
                for &quote in &quotes {
                    if !fits_somewhere || fits(quote.grant.charged, self.free[quote.worker]) {
                        menus[quote.worker].push((index, quote));
                    }
                }
            }
            if !unplaceable.is_empty() {
                for index in unplaceable.drain(..).rev() {
                    let pending = self.remove_queued(now, index);
                    self.finish(pending.job, now, Some(pending.failure()));
                }
                continue;
            }

            let mut best = None;
            for (worker, menu) in menus
                .iter()
                .enumerate()
                .filter(|(_, menu)| !menu.is_empty())
            {
                let (kernel_now, window) = match self.hold {
                    Some(hold) if hold.worker == worker => {
                        let remaining = narrow(hold.starts_at.saturating_sub(now));
                        let kernel_now = narrow(now).min(u64::MAX - remaining);
                        (kernel_now, Window::BackfillUntil(kernel_now + remaining))
                    }
                    Some(_) => (narrow(now), Window::NoReservation),
                    None => (narrow(now), Window::Open),
                };
                candidates.clear();
                candidates.extend(menu.iter().map(|&(index, quote)| {
                    let pending = &self.ready[index];
                    let job = &self.workload.jobs[pending.job];
                    Candidate {
                        tier: job.tier,
                        ready_ms: kernel_now.saturating_sub(narrow(now - pending.ready_ms)),
                        tail_seconds: job.tail_seconds,
                        demand: quote.grant.charged,
                        duration_ms: quote.duration_ms,
                    }
                }));
                let capacity = self.workload.workers[worker].capacity;
                let free = self.free[worker];
                let mut selection =
                    packing::select(&candidates, free, capacity, kernel_now, window, self.params);
                if let Selection::Reserve(i) = selection
                    && expired.is_some_and(|hold| hold.job == self.ready[menu[i].0].job)
                {
                    // An elapsed lease does not become a fresh fence in the same scan.
                    selection = packing::select(
                        &candidates,
                        free,
                        capacity,
                        kernel_now,
                        Window::NoReservation,
                        self.params,
                    );
                }
                let (index, preference, decision) = match selection {
                    Selection::Dispatch(i) => {
                        let (index, quote) = menu[i];
                        let score = self.score(quote).expect("kernel chose a fitting grant");
                        (
                            index,
                            u128::MAX - u128::from(score),
                            Decision::Dispatch(quote),
                        )
                    }
                    Selection::Reserve(i) => {
                        let (index, quote) = menu[i];
                        let Some(starts_at) = self.reservation_start(now, quote) else {
                            continue;
                        };
                        let hold = Hold {
                            job: self.ready[index].job,
                            worker,
                            starts_at,
                            expires_at: starts_at
                                + (u128::from(self.params.reservation_grace_seconds) * 1000)
                                    .max(starts_at - now),
                        };
                        (index, starts_at, Decision::Reserve(hold))
                    }
                    Selection::None => continue,
                };
                if best
                    .as_ref()
                    .is_none_or(|&(best_index, best_preference, _)| {
                        (index, preference) < (best_index, best_preference)
                    })
                {
                    best = Some((index, preference, decision));
                }
            }
            match best {
                Some((index, _, Decision::Dispatch(quote))) => self.start_queued(now, index, quote),
                Some((_, _, Decision::Reserve(hold))) => self.hold = Some(hold),
                None => break,
            }
        }
    }

    fn score(&self, placement: Placement) -> Option<u64> {
        packing_score(
            placement.grant.charged,
            self.free[placement.worker],
            self.workload.workers[placement.worker].capacity,
        )
    }

    fn reservation_start(&self, now: u128, placement: Placement) -> Option<u128> {
        // Completion events follow the hidden build curves, but reservation projections see
        // only each running grant's original prediction, just as they do in dispatch.
        let mut releases: Vec<_> = self
            .completions
            .iter()
            .filter_map(|(&(_, index), running)| {
                let attempt = self.attempts[index];
                (attempt.worker == placement.worker).then(|| {
                    let duration = running.predicted_duration_ms.unwrap_or_else(|| {
                        self.params.default_duration_seconds().saturating_mul(1000)
                    });
                    let end = attempt.started_ms + u128::from(duration);
                    let remaining = if end > now {
                        narrow(end - now)
                    } else {
                        OVERDUE_REMAINING_MS
                    };
                    (remaining, attempt.grant.charged)
                })
            })
            .collect();
        packing::earliest_start(
            self.free[placement.worker],
            placement.grant.charged,
            self.workload.workers[placement.worker].capacity,
            &mut releases,
        )
        .map(|remaining| now + u128::from(remaining))
    }

    fn remove_queued(&mut self, now: u128, index: usize) -> Pending {
        let pending = self
            .ready
            .remove(index)
            .expect("selected job is still queued");
        self.dequeue(now, &pending);
        pending
    }

    fn start_queued(&mut self, now: u128, index: usize, placement: Placement) {
        let pending = self.remove_queued(now, index);
        self.start(now, pending, placement);
    }

    fn start(&mut self, now: u128, pending: Pending, placement: Placement) {
        let Placement {
            worker,
            grant,
            retry_state,
            duration_ms,
        } = placement;
        let curve = self.workload.jobs[pending.job].curve;
        let capacity = self.workload.workers[worker].capacity;
        let (memory, disk) = curve.peaks(grant.jobs);
        let failure = if memory > u128::from(grant.charged.memory_bytes) {
            Some(FailureClass::MemoryStrong)
        } else if disk > u128::from(grant.charged.disk_bytes) {
            Some(FailureClass::DiskStrong)
        } else if curve
            .race_above_jobs
            .is_some_and(|limit| grant.jobs > limit)
        {
            Some(FailureClass::SuspectedRace)
        } else {
            None
        };
        // Curves do not specify the instant an attempt fails; model its full duration.
        let duration = curve.duration(grant, capacity);
        let finished_ms = now.saturating_add(duration);
        let index = self.attempts.len();
        let attempt = match pending.next {
            NextAttempt::First => 1,
            NextAttempt::Retry { completed, .. } => completed + 1,
        };
        let free = &mut self.free[worker];
        free.cpu_millis -= grant.charged.cpu_millis;
        free.memory_bytes -= grant.charged.memory_bytes;
        free.disk_bytes -= grant.charged.disk_bytes;
        self.running.add(grant.charged);
        self.attempts.push(Attempt {
            job: pending.job,
            attempt,
            worker,
            started_ms: now,
            finished_ms,
            grant,
            failure,
            true_memory_bytes: memory,
            true_disk_bytes: disk,
        });
        self.completions.insert(
            (finished_ms, index),
            RunningAttempt {
                retry_state,
                predicted_duration_ms: duration_ms,
            },
        );
    }

    fn complete(&mut self, index: usize, state: RetryState) {
        let attempt = self.attempts[index];
        let resources = attempt.grant.charged;
        let free = &mut self.free[attempt.worker];
        free.cpu_millis += resources.cpu_millis;
        free.memory_bytes += resources.memory_bytes;
        free.disk_bytes += resources.disk_bytes;
        self.running.remove(resources);

        if matches!(self.mode, Mode::Adaptive) {
            self.learn(attempt);
            if let Some(failure) = attempt.failure
                && attempt.attempt < self.workload.max_attempts
            {
                self.enqueue(Pending {
                    job: attempt.job,
                    ready_ms: attempt.finished_ms,
                    next: NextAttempt::Retry {
                        previous: attempt.grant,
                        failure,
                        state,
                        completed: attempt.attempt,
                    },
                });
                return;
            }
        }
        self.finish(
            attempt.job,
            attempt.finished_ms,
            attempt.failure.map(JobFailure::AttemptFailed),
        );
    }

    fn learn(&mut self, attempt: Attempt) {
        let job = &self.workload.jobs[attempt.job];
        let worker = &self.workload.workers[attempt.worker];
        let succeeded = attempt.failure.is_none();
        let sample = ProfileSample {
            job_id: job.job_id,
            attempt: attempt.attempt,
            recipe_type: job.recipe_type.clone(),
            execution_class: worker.execution_class,
            versrel: job.versrel.clone(),
            outcome: if succeeded {
                BuildOutcome::Succeeded
            } else {
                BuildOutcome::Failed
            },
            failure_class: attempt.failure,
            grant: Some(attempt.grant),
            main_wall_ms: succeeded.then(|| narrow(attempt.finished_ms - attempt.started_ms)),
            main_cpu_ms: succeeded
                .then(|| job.curve.serial_ms.saturating_add(job.curve.parallel_ms)),
            setup_ms: Some(0),
            post_ms: Some(0),
            working_set_peak: Some(narrow(
                attempt
                    .true_memory_bytes
                    .min(u128::from(attempt.grant.charged.memory_bytes)),
            )),
            memory_peak: None,
            disk_peak: Some(narrow(
                attempt
                    .true_disk_bytes
                    .min(u128::from(attempt.grant.charged.disk_bytes)),
            )),
            oom_kills: Some(u64::from(
                attempt.failure == Some(FailureClass::MemoryStrong),
            )),
            quality: None,
        };
        match self.profiles.entry(job.package.as_str()) {
            Entry::Occupied(mut entry) => {
                let profile = entry.get_mut();
                profile.samples.push(sample);
                *profile = fit_with_params(&profile.samples, self.params);
            }
            Entry::Vacant(entry) => {
                entry.insert(fit_with_params(std::slice::from_ref(&sample), self.params));
            }
        }
    }

    fn finish(&mut self, job: usize, now: u128, failure: Option<JobFailure>) {
        self.results[job] = Some(JobResult {
            job_id: self.workload.jobs[job].job_id,
            finished_ms: now,
            failure,
        });
    }
}

impl Pending {
    fn failure(&self) -> JobFailure {
        match self.next {
            NextAttempt::First => JobFailure::Unplaceable,
            NextAttempt::Retry { failure, .. } => JobFailure::AttemptFailed(failure),
        }
    }
}

fn admits(workload: &Workload, worker: &Worker, policy: &EffectivePolicy) -> bool {
    policy.isolation_policy.admits(worker.execution_class)
        && policy
            .worker_pool
            .as_ref()
            .is_none_or(|pool| workload.pool.as_ref() == Some(pool))
        && policy.capabilities.is_subset(&worker.capabilities)
}

fn fits(demand: ResourceVector, capacity: ResourceVector) -> bool {
    demand.cpu_millis <= capacity.cpu_millis
        && demand.memory_bytes <= capacity.memory_bytes
        && demand.disk_bytes <= capacity.disk_bytes
}

fn static_grant(job: &Job) -> ResourceGrant {
    fn capped(value: u64, cap: Option<u64>) -> u64 {
        value.min(cap.unwrap_or(u64::MAX))
    }

    let mut grant = job.static_grant;
    let policy = &job.policy;
    grant.charged.cpu_millis = capped(grant.charged.cpu_millis, policy.cap_cpu);
    grant.charged.memory_bytes = capped(grant.charged.memory_bytes, policy.cap_memory);
    grant.charged.disk_bytes = capped(grant.charged.disk_bytes, policy.cap_disk);
    grant.cpu_limit_millis = capped(grant.cpu_limit_millis, policy.cap_cpu);
    grant.jobs = grant.jobs.min(policy.max_jobs.unwrap_or(u32::MAX));
    grant.jobs = grant.jobs.min(job.maxjobs.unwrap_or(u32::MAX));
    if let Some(cpu) = policy.cap_cpu {
        grant.jobs = grant
            .jobs
            .min(u32::try_from((cpu / 1000).max(1)).unwrap_or(u32::MAX));
    }
    grant
}

impl BuildCurve {
    fn peaks(self, jobs: u32) -> (u128, u128) {
        let jobs = u128::from(jobs);
        (
            u128::from(self.memory_base_bytes) + u128::from(self.memory_per_job_bytes) * jobs,
            u128::from(self.disk_base_bytes) + u128::from(self.disk_per_job_bytes) * jobs,
        )
    }

    fn duration(self, grant: ResourceGrant, capacity: ResourceVector) -> u128 {
        let cpu = u128::from(grant.cpu_limit_millis.min(capacity.cpu_millis));
        let serial = (u128::from(self.serial_ms) * 1000).div_ceil(cpu.min(1000));
        let parallel =
            (u128::from(self.parallel_ms) * 1000).div_ceil(cpu.min(u128::from(grant.jobs) * 1000));
        (serial + parallel).max(1)
    }
}

#[derive(Default, Clone, Copy)]
struct Totals {
    cpu: u128,
    memory: u128,
    disk: u128,
}

impl Totals {
    fn add(&mut self, resources: ResourceVector) {
        self.cpu += u128::from(resources.cpu_millis);
        self.memory += u128::from(resources.memory_bytes);
        self.disk += u128::from(resources.disk_bytes);
    }

    fn remove(&mut self, resources: ResourceVector) {
        self.cpu -= u128::from(resources.cpu_millis);
        self.memory -= u128::from(resources.memory_bytes);
        self.disk -= u128::from(resources.disk_bytes);
    }

    fn load(self, running: Self, requested: Self) -> ClusterLoad {
        fn pressure(used: u128, pending: u128, capacity: u128) -> f64 {
            (used + pending) as f64 / capacity.max(1) as f64
        }

        ClusterLoad {
            cpu_pressure: pressure(running.cpu, requested.cpu, self.cpu),
            memory_pressure: pressure(running.memory, requested.memory, self.memory),
            capacity: ResourceVector {
                cpu_millis: narrow(self.cpu),
                memory_bytes: narrow(self.memory),
                disk_bytes: narrow(self.disk),
            },
        }
    }
}

fn narrow(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn metrics(
    workload: &Workload,
    attempts: &[Attempt],
    jobs: &[JobResult],
    longest_queued_ms: u128,
) -> Metrics {
    fn rate(count: usize, total: usize) -> Option<f64> {
        (total != 0).then(|| count as f64 / total as f64)
    }

    let mut ratios = Vec::new();
    let mut sampled_builds = 0;
    let mut first_attempt_ooms = 0;
    let mut memory_covered = 0;
    let mut first_sample = u128::MAX;
    let mut last_sample = 0;
    for attempt in attempts.iter().filter(|attempt| attempt.attempt == 1) {
        sampled_builds += 1;
        first_sample = first_sample.min(attempt.finished_ms);
        last_sample = last_sample.max(attempt.finished_ms);
        first_attempt_ooms += usize::from(attempt.failure == Some(FailureClass::MemoryStrong));
        memory_covered += usize::from(
            u128::from(attempt.grant.charged.memory_bytes) >= attempt.true_memory_bytes,
        );
        if attempt.true_memory_bytes != 0 {
            ratios
                .push(attempt.grant.charged.memory_bytes as f64 / attempt.true_memory_bytes as f64);
        }
    }
    ratios.sort_unstable_by(f64::total_cmp);
    let mid = ratios.len() / 2;
    let median_memory_ratio = ratios.get(mid).map(|&hi| {
        if ratios.len().is_multiple_of(2) {
            ratios[mid - 1].midpoint(hi)
        } else {
            hi
        }
    });

    let last_finish = jobs.iter().map(|job| job.finished_ms).max();
    let first_arrival = workload
        .jobs
        .iter()
        .map(|job| u128::from(job.arrival_ms))
        .min();
    Metrics {
        total_jobs: jobs.len(),
        sampled_builds,
        sample_span_ms: (sampled_builds != 0).then(|| last_sample - first_sample),
        memory_samples: sampled_builds,
        memory_covered,
        memory_coverage: rate(memory_covered, sampled_builds),
        memory_ratio_samples: ratios.len(),
        median_memory_ratio,
        makespan_ms: last_finish
            .zip(first_arrival)
            .map(|(last, first)| last - first),
        longest_queued_ms,
        first_attempt_ooms,
        first_attempt_oom_rate: rate(first_attempt_ooms, sampled_builds),
        succeeded_jobs: jobs.iter().filter(|job| job.failure.is_none()).count(),
    }
}
