//! Discrete parallelism, execution-time prediction, and reproducible exploration.

#[cfg(kani)]
mod verification;

pub(crate) const MILLICORES_PER_CORE: u64 = 1000;

pub(crate) fn cpu_jobs_cap(cpu_millis: u64) -> u32 {
    let whole_cores = cpu_millis / MILLICORES_PER_CORE;
    u32::try_from(whole_cores.max(u64::from(cpu_millis > 0))).unwrap_or(u32::MAX)
}

pub(crate) fn jobs_cap(cpu_millis: u64, caps: &[Option<u32>]) -> u32 {
    caps.iter()
        .flatten()
        .copied()
        .fold(cpu_jobs_cap(cpu_millis), u32::min)
}

pub(crate) fn next_rung(jobs: u32) -> Option<u32> {
    match jobs {
        1..=3 => Some(jobs + 1),
        j if j.is_power_of_two() => j.checked_add(j / 2),
        j => j.checked_add(j / 3),
    }
}

fn previous_rung(jobs: u32) -> Option<u32> {
    match jobs {
        1 => None,
        2..=4 => Some(jobs - 1),
        j if j.is_power_of_two() => Some(j / 4 * 3),
        j => Some(j / 3 * 2),
    }
}

pub(crate) fn rungs(cap: u32) -> impl Iterator<Item = u32> {
    std::iter::successors(Some(1), |&j| next_rung(j)).take_while(move |&j| j <= cap)
}

#[derive(Clone, Copy)]
pub(crate) struct Timing {
    pub(crate) serial_ms: f64,
    pub(crate) parallel_ms: f64,
    pub(crate) cpu_ms: f64,
    pub(crate) fixed_ms: f64,
}

impl Timing {
    pub(crate) fn main_ms(self, jobs: u32) -> f64 {
        let jobs = f64::from(jobs);
        (self.serial_ms + self.parallel_ms / jobs).max(self.cpu_ms / jobs)
    }

    pub(crate) fn total_ms(self, jobs: u32) -> f64 {
        self.fixed_ms + self.main_ms(jobs)
    }
}

/// Pick an immediate neighbor only for the sampled share of jobs.
pub(crate) fn explore(
    jobs: u32,
    cap: u32,
    job_id: i64,
    fraction: f64,
    feasible: impl Fn(u32) -> bool,
) -> Option<u32> {
    if fraction == 0.0 {
        return None;
    }

    // SplitMix64's integer mixer avoids correlations with consecutive IDs.
    let mut hash = (job_id as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
    hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^= hash >> 31;
    let draw = (hash >> 11) as f64 / (1_u64 << 53) as f64;
    if draw >= fraction {
        return None;
    }

    let lower = previous_rung(jobs);
    let higher = next_rung(jobs);
    let (first, second) = if hash & 1 == 0 {
        (lower, higher)
    } else {
        (higher, lower)
    };
    [first, second]
        .into_iter()
        .flatten()
        .find(|&j| j <= cap && feasible(j))
}
