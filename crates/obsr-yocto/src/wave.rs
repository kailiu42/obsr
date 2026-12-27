//! Select one build wave from a fresh, validated plan and the settled cycle.

use std::collections::BTreeSet;

use obsr_model::types::MultibuildName;
use obsr_model::yocto::YoctoModeReason;

use crate::context::{BitbakeInput, ContextInputs};
use crate::impact::{Impact, UnitImpact};

/// Repository limits when precise mode is enabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreciseLimits {
    pub max_roots: usize,
    pub max_remaining: usize,
    pub max_waves: u32,
}

impl Default for PreciseLimits {
    fn default() -> Self {
        Self {
            max_roots: 8,
            max_remaining: 8,
            max_waves: 3,
        }
    }
}

/// Global build inputs relative to the last successful baseline.
/// Per-recipe source revisions (including `AUTOREV`) are not global inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Baseline {
    Missing,
    GlobalConfigChanged,
    Compatible,
}

impl Baseline {
    /// Compare only inputs shared by the composition. Layer commits and
    /// source revisions are attributed to individual units by the planner.
    #[must_use]
    pub fn compare(current: &ContextInputs, last_success: Option<&ContextInputs>) -> Self {
        let Some(last) = last_success else {
            return Self::Missing;
        };
        let same_source = |a: &BitbakeInput, b: &BitbakeInput| {
            a.project == b.project && a.commit == b.commit && a.subdir == b.subdir
        };
        if current.schema_version == last.schema_version
            && current.domain_id == last.domain_id
            && current.release == last.release
            && current.executor_image == last.executor_image
            && same_source(&current.bitbake, &last.bitbake)
            && current.core_project == last.core_project
            && same_source(&current.core_snapshot, &last.core_snapshot)
            && current.machine == last.machine
            && current.distro == last.distro
            && current.local_conf == last.local_conf
            && current.targets == last.targets
            && current.layers.len() == last.layers.len()
            && current
                .layers
                .iter()
                .zip(&last.layers)
                .all(|(a, b)| a.project == b.project && a.subdir == b.subdir && a.mount == b.mount)
        {
            Self::Compatible
        } else {
            Self::GlobalConfigChanged
        }
    }
}

/// Persisted history in the current scheduling cycle, excluding unsettled waves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Initial,
    Precise {
        waves: u32,
        /// At least one member of the last wave no longer needs execution.
        progressed: bool,
    },
    Batch {
        rounds: u32,
        /// Keep the reason for entering batch mode until the cycle ends.
        reason: YoctoModeReason,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub enum Decision<'a> {
    Converged,
    /// One job per unit, in deterministic order, with no pending prerequisites.
    Precise(Vec<&'a MultibuildName>),
    Batch(YoctoModeReason),
    BatchExhausted,
}

/// Decide just the next wave. After dispatch, wait for all jobs to settle and
/// analyze a new plan before deciding again. A new cycle resets `phase`.
#[must_use]
pub fn decide<'a>(
    impact: &Impact<'a>,
    limits: Option<PreciseLimits>,
    baseline: Baseline,
    phase: Phase,
    max_batch_rounds: u32,
) -> Decision<'a> {
    use YoctoModeReason::{
        ColdStart, GlobalConfigChanged, PreciseDisabled, PreciseNotConverged, RootsOverThreshold,
    };

    if impact.changed().is_empty() {
        return Decision::Converged;
    }
    let batch = |reason| {
        let rounds = match phase {
            Phase::Batch { rounds, .. } => rounds,
            _ => 0,
        };
        if rounds >= max_batch_rounds {
            Decision::BatchExhausted
        } else {
            Decision::Batch(reason)
        }
    };
    if let Phase::Batch { reason, .. } = phase {
        return batch(reason);
    }
    let Some(limits) = limits else {
        return batch(PreciseDisabled);
    };
    match baseline {
        Baseline::Missing => return batch(ColdStart),
        Baseline::GlobalConfigChanged => return batch(GlobalConfigChanged),
        Baseline::Compatible => {}
    }

    let roots = impact.roots();
    let remaining = impact.changed().len() - impact.changed_targets().len();
    let candidates = match phase {
        Phase::Initial if roots.len() > limits.max_roots => return batch(RootsOverThreshold),
        Phase::Initial if limits.max_waves == 0 => return batch(PreciseNotConverged),
        Phase::Initial if !roots.is_empty() => roots,
        Phase::Precise { waves, progressed } if !progressed || waves >= limits.max_waves => {
            return batch(PreciseNotConverged);
        }
        _ if remaining > limits.max_remaining => return batch(PreciseNotConverged),
        _ => impact.changed(),
    };

    let candidates: BTreeSet<_> = candidates.iter().copied().collect();
    let mut pending_closure = BTreeSet::new();
    let mut ready = Vec::new();
    for unit in impact.plan().topological() {
        // Even an unchanged intermediate unit can connect two pending units.
        let has_pending_dependency = unit
            .dependencies
            .iter()
            .any(|dependency| pending_closure.contains(dependency));
        if !has_pending_dependency && candidates.contains(&unit.unit) {
            ready.push(&unit.unit);
        }
        if has_pending_dependency || impact.state(&unit.unit) == Some(UnitImpact::Changed) {
            pending_closure.insert(&unit.unit);
        }
    }

    if ready.is_empty() {
        batch(PreciseNotConverged)
    } else {
        Decision::Precise(ready)
    }
}
