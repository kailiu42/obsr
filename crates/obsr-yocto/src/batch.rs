//! Group actionable units into one keep-going BitBake job.

use std::collections::{BTreeMap, BTreeSet};

use obsr_model::types::{MultibuildName, Sha256};
use obsr_model::yocto::{YoctoJobMode, YoctoJobSpec, YoctoSchemaVersion};

use crate::impact::Impact;

/// Immutable scheduling inputs, before the dispatcher assigns a job attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Batch<'a> {
    pub spec: YoctoJobSpec,
    /// Exact member set and pinned signatures for transactional settlement.
    pub expected: BTreeMap<MultibuildName, Sha256>,
    /// Explicit rebuilds for which the runner must ignore existing sstate.
    pub ignore_sstate: BTreeSet<MultibuildName>,
    /// The complete configured target list, not just the changed units.
    targets: Vec<&'a str>,
}

impl Batch<'_> {
    /// Pass as separate arguments to BitBake, never as a shell command.
    pub fn arguments(&self) -> impl Iterator<Item = &str> + '_ {
        ["-k", "--"].into_iter().chain(self.targets.iter().copied())
    }
}

/// Produce one batch when there is work. Reuse the analyzed plan so a job
/// cannot inadvertently carry membership computed for a different graph.
///
/// The caller enforces the enqueue watermark, leader epoch and absence of any
/// unsettled wave before persisting this decision. It must freeze the execution
/// context, cache inputs and forced recipe PNs in `spec` before enqueueing.
#[must_use]
pub fn schedule<'a>(plan_id: i64, impact: &Impact<'a>) -> Option<Batch<'a>> {
    let plan = impact.plan();
    let expected: BTreeMap<_, _> = impact
        .changed()
        .iter()
        .filter_map(|name| {
            let unit = plan.unit(name)?;
            Some((unit.unit.clone(), unit.signature.clone()))
        })
        .collect();
    if expected.is_empty() {
        return None;
    }
    let ignore_sstate = expected
        .keys()
        .filter(|name| impact.is_forced(name))
        .cloned()
        .collect();
    Some(Batch {
        spec: YoctoJobSpec {
            version: YoctoSchemaVersion::V1,
            plan_id,
            mode: YoctoJobMode::Batch,
            mode_reason: None,
            execution: None,
            inputs: Vec::new(),
            ignore_sstate: Vec::new(),
            check_disabled_units: Vec::new(),
        },
        expected,
        ignore_sstate,
        targets: plan.targets().keys().map(String::as_str).collect(),
    })
}
