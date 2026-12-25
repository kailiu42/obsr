//! Decide which results can update the current composition state.

use std::collections::BTreeMap;
use std::fmt;

use obsr_model::types::{MultibuildName, Sha256};
use obsr_model::yocto::{
    LayerPath, YoctoBuildArtifact, YoctoBuildOutput, YoctoSkipReason, YoctoUnitStatus,
};

use crate::impact::History;
use crate::plan::{PlanGraph, ValidatedPlan};

/// Visible OBS package status. Diagnostics belong in `details`, not the code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Code {
    Succeeded,
    Scheduled,
    Building,
    Finished,
    Failed,
    Blocked,
    Unresolvable,
    Broken,
    Excluded,
    Disabled,
}

impl Code {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Scheduled => "scheduled",
            Self::Building => "building",
            Self::Finished => "finished",
            Self::Failed => "failed",
            Self::Blocked => "blocked",
            Self::Unresolvable => "unresolvable",
            Self::Broken => "broken",
            Self::Excluded => "excluded",
            Self::Disabled => "disabled",
        }
    }
}

/// A visible package state and its optional diagnostic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Status {
    pub code: Code,
    pub details: Option<String>,
}

impl Status {
    fn new(code: Code) -> Self {
        Self {
            code,
            details: None,
        }
    }

    fn with_details(code: Code, details: impl Into<String>) -> Self {
        Self {
            code,
            details: Some(details.into()),
        }
    }

    /// Status for a target or unit that did not resolve to runnable work.
    #[must_use]
    pub fn skipped(reason: &YoctoSkipReason) -> Self {
        match reason {
            YoctoSkipReason::Excluded { details } => Self::with_details(Code::Excluded, details),
            YoctoSkipReason::MissingProvider { provider } => {
                Self::with_details(Code::Unresolvable, format!("missing provider {provider}"))
            }
            YoctoSkipReason::MissingTarget => {
                Self::with_details(Code::Unresolvable, "target not found")
            }
        }
    }
}

/// Live state not represented by a stored build result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Activity<'a> {
    Disabled,
    Broken(&'a str),
    Fetching,
    Queued,
    Running,
    Importing,
    AwaitingPlan,
}

/// Find newly confirmed successes when installing a plan.
///
/// Persist these signatures without rebuilding. Keep prior successful
/// signatures when the new plan does not confirm the most recent attempt.
pub fn confirm_successes<'a>(
    plan: &'a ValidatedPlan,
    history: &'a BTreeMap<MultibuildName, History>,
) -> impl Iterator<Item = (&'a MultibuildName, &'a Sha256)> + 'a {
    plan.topological().filter_map(move |unit| {
        let history = history.get(&unit.unit)?;
        let actual = history.actual_success.as_ref()?;
        (unit.skip_reason.is_none()
            && actual == &unit.signature
            && history.last_success.as_ref() != Some(actual))
        .then_some((&unit.unit, actual))
    })
}

/// Build a status view, deriving blocking from the current dependency graph.
///
/// A result discarded or invalidated by a new plan cannot hold a dependency.
/// `actual_success` matching the new plan is immediately visible as succeeded.
#[must_use]
pub fn classify(
    plan: &ValidatedPlan,
    history: &BTreeMap<MultibuildName, History>,
    activity: &BTreeMap<MultibuildName, Activity<'_>>,
) -> BTreeMap<MultibuildName, Status> {
    let mut states: BTreeMap<_, Status> = BTreeMap::new();
    for unit in plan.topological() {
        let active = activity.get(&unit.unit).copied();
        let past = history.get(&unit.unit);
        let status = match (active, &unit.skip_reason) {
            (Some(Activity::Disabled), _) => Status::new(Code::Disabled),
            (Some(Activity::Broken(details)), _) => Status::with_details(Code::Broken, details),
            (_, Some(reason)) => Status::skipped(reason),
            (Some(Activity::Fetching), _) => {
                Status::with_details(Code::Blocked, "waiting for fetch")
            }
            (Some(Activity::Queued), _) => Status::new(Code::Scheduled),
            (Some(Activity::Running), _) => Status::new(Code::Building),
            (Some(Activity::Importing), _) => Status::new(Code::Finished),
            (Some(Activity::AwaitingPlan), _) => {
                Status::with_details(Code::Finished, "awaiting signature confirmation")
            }
            (None, _) => {
                if let Some(dep) = unit
                    .dependencies
                    .iter()
                    .filter(|dep| {
                        states
                            .get(*dep)
                            .is_some_and(|state| state.code != Code::Succeeded)
                    })
                    .min()
                {
                    Status::with_details(Code::Blocked, format!("waiting for {dep}"))
                } else if past.and_then(|h| h.failed.as_ref()) == Some(&unit.signature) {
                    Status::with_details(Code::Failed, "build failed at the current signature")
                } else if past.is_some_and(|h| {
                    h.last_success.as_ref() == Some(&unit.signature)
                        || h.actual_success.as_ref() == Some(&unit.signature)
                }) {
                    Status::new(Code::Succeeded)
                } else {
                    Status::new(Code::Scheduled)
                }
            }
        };
        states.insert(unit.unit.clone(), status);
    }
    states
}

/// Identity fenced by the trusted job lease, not read from the result DTO.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttemptKey {
    pub job_id: i64,
    pub attempt: u32,
}

/// The source plan and exact membership pinned when the job was created.
#[derive(Clone, Copy, Debug)]
pub struct PinnedJob<'a> {
    pub key: AttemptKey,
    pub plan_id: i64,
    pub plan: &'a PlanGraph,
    pub expected: &'a BTreeMap<MultibuildName, Sha256>,
}

/// State re-read under the composition lock by the caller.
#[derive(Clone, Copy, Debug)]
pub struct Current<'a> {
    pub plan_id: i64,
    /// No graph means no adoption, even though the pinned report is still validated.
    pub plan: Option<&'a PlanGraph>,
    /// Unit -> job ID of most recently written outcome.
    pub latest_jobs: &'a BTreeMap<MultibuildName, i64>,
    pub history: &'a BTreeMap<MultibuildName, History>,
}

/// The caller verifies exact durable replay or detects a conflicting submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Unsettled,
    Replay,
    Conflict,
}

/// New data to write for one accepted member, without erasing previous success.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedUnit<'a> {
    pub status: Status,
    pub actual_signature: Option<&'a Sha256>,
    /// Failed results hold at the actual signature, or the job's expected one.
    pub failure_signature: Option<&'a Sha256>,
    /// Update recent success only when actual == current expected.
    pub confirmed_success: Option<&'a Sha256>,
}

/// Idempotent settlement or the subset of results still valid for the target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Settlement<'a> {
    Replay,
    Apply {
        units: BTreeMap<&'a MultibuildName, AppliedUnit<'a>>,
        /// Claims for accepted successful units, including unconfirmed success.
        /// Do not publish until signature confirmation and storage verification.
        artifacts: BTreeMap<&'a LayerPath, &'a YoctoBuildArtifact>,
    },
}

/// Why a submission cannot be applied atomically.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongAttempt,
    ConflictingReplay,
    InvalidMembership,
    InvalidBlockingDependency,
    InvalidArtifact,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongAttempt => "result does not match the pinned job attempt",
            Self::ConflictingReplay => "submission conflicts with the settled attempt",
            Self::InvalidMembership => "result must cover exactly the pinned job members",
            Self::InvalidBlockingDependency => "reported blocker is not a pinned dependency",
            Self::InvalidArtifact => "artifact path is repeated or its owner did not succeed",
        })
    }
}

impl std::error::Error for Error {}

/// Validate the entire report before deciding which units and artifacts to retain.
///
/// The caller derives `submitted` and `delivery` from the fenced committed lease.
/// Reports for an older plan need actual signature evidence for each adopted unit.
/// A failed report without actual evidence uses the pinned signature for a hold,
/// but this fallback does not make an old report eligible for adoption.
///
/// # Errors
///
/// Rejects a mismatched attempt, conflicting replay, incomplete or duplicate
/// membership, invalid blocker, or ambiguous artifact ownership.
pub fn settle<'a>(
    job: PinnedJob<'a>,
    current: Current<'_>,
    submitted: AttemptKey,
    delivery: Delivery,
    output: &'a YoctoBuildOutput,
) -> Result<Settlement<'a>, Error> {
    if already_settled(job.key, submitted, delivery)? {
        return Ok(Settlement::Replay);
    }
    validate_membership(job)?;
    let mut reports = BTreeMap::new();
    for report in &output.units {
        if !job.expected.contains_key(&report.unit)
            || reports.insert(&report.unit, &report.status).is_some()
        {
            return Err(Error::InvalidMembership);
        }
        if let YoctoUnitStatus::Blocked { dependency } = &report.status
            && !job
                .plan
                .unit(&report.unit)
                .is_some_and(|unit| unit.dependencies.contains(dependency))
        {
            return Err(Error::InvalidBlockingDependency);
        }
    }
    if reports.len() != job.expected.len() {
        return Err(Error::InvalidMembership);
    }
    let mut artifacts = BTreeMap::new();
    for artifact in &output.artifacts {
        if !matches!(
            reports.get(&artifact.unit),
            Some(YoctoUnitStatus::Succeeded { .. })
        ) || artifacts.insert(&artifact.path, artifact).is_some()
        {
            return Err(Error::InvalidArtifact);
        }
    }

    let Some(current_plan) = current.plan else {
        return Ok(empty_settlement());
    };
    let mut units: BTreeMap<_, AppliedUnit<'_>> = BTreeMap::new();
    for wanted in current_plan
        .topological()
        .filter(|unit| unit.skip_reason.is_none())
    {
        let (Some((&name, &report)), Some(expected)) = (
            reports.get_key_value(&wanted.unit),
            job.expected.get(&wanted.unit),
        ) else {
            continue;
        };
        let actual = match report {
            YoctoUnitStatus::Succeeded { actual_signature } => Some(actual_signature),
            YoctoUnitStatus::Failed {
                actual_signature, ..
            } => actual_signature.as_ref(),
            YoctoUnitStatus::Blocked { .. } => None,
        };
        if !accepts(job, current, name, actual, &wanted.signature) {
            continue;
        }
        let (status, failure_signature, confirmed_success) = match report {
            YoctoUnitStatus::Succeeded { actual_signature }
                if actual_signature == &wanted.signature =>
            {
                (Status::new(Code::Succeeded), None, actual)
            }
            YoctoUnitStatus::Succeeded { .. } => (
                Status::with_details(Code::Finished, "awaiting signature confirmation"),
                None,
                None,
            ),
            YoctoUnitStatus::Failed { details, .. } => (
                Status {
                    code: Code::Failed,
                    details: details.clone(),
                },
                actual.or(Some(expected)),
                None,
            ),
            YoctoUnitStatus::Blocked { .. } => {
                let blocker = wanted
                    .dependencies
                    .iter()
                    .filter(|&dependency| {
                        current_plan.unit(dependency).is_some_and(|dep| {
                            dep.skip_reason.is_none()
                                && units.get(dependency).map_or_else(
                                    || {
                                        current
                                            .history
                                            .get(dependency)
                                            .and_then(|h| h.failed.as_ref())
                                    },
                                    |result| result.failure_signature,
                                ) == Some(&dep.signature)
                        })
                    })
                    .min();
                if let Some(dependency) = blocker {
                    (
                        Status::with_details(
                            Code::Blocked,
                            format!("dependency {dependency} failed"),
                        ),
                        None,
                        None,
                    )
                } else {
                    (
                        Status::with_details(
                            Code::Failed,
                            "no dependency has failed at its current signature",
                        ),
                        Some(expected),
                        None,
                    )
                }
            }
        };
        units.insert(
            name,
            AppliedUnit {
                status,
                actual_signature: actual,
                failure_signature,
                confirmed_success,
            },
        );
    }
    artifacts.retain(|_, artifact| units.contains_key(&artifact.unit));
    Ok(Settlement::Apply { units, artifacts })
}

/// Settle a terminal attempt that has no importable output.
///
/// Each still-relevant unit is failed at its pinned signature, with the
/// termination reason; replay returns no writes.
///
/// # Errors
///
/// Rejects an unfenced attempt, conflicting replay, or invalid job membership.
pub fn settle_lost<'a>(
    job: PinnedJob<'a>,
    current: Current<'_>,
    submitted: AttemptKey,
    delivery: Delivery,
    reason: &str,
) -> Result<Settlement<'a>, Error> {
    if already_settled(job.key, submitted, delivery)? {
        return Ok(Settlement::Replay);
    }
    validate_membership(job)?;
    let Some(current_plan) = current.plan else {
        return Ok(empty_settlement());
    };
    let units = job
        .expected
        .iter()
        .filter_map(|(unit, expected)| {
            let wanted = current_plan
                .unit(unit)
                .filter(|u| u.skip_reason.is_none())?;
            accepts(job, current, unit, Some(expected), &wanted.signature).then(|| {
                (
                    unit,
                    AppliedUnit {
                        status: Status::with_details(Code::Failed, reason),
                        actual_signature: None,
                        failure_signature: Some(expected),
                        confirmed_success: None,
                    },
                )
            })
        })
        .collect();
    Ok(Settlement::Apply {
        units,
        artifacts: BTreeMap::new(),
    })
}

fn empty_settlement() -> Settlement<'static> {
    Settlement::Apply {
        units: BTreeMap::new(),
        artifacts: BTreeMap::new(),
    }
}

fn validate_membership(job: PinnedJob<'_>) -> Result<(), Error> {
    if job.expected.is_empty()
        || job.expected.iter().any(|(name, signature)| {
            !job.plan
                .unit(name)
                .is_some_and(|unit| unit.skip_reason.is_none() && &unit.signature == signature)
        })
    {
        Err(Error::InvalidMembership)
    } else {
        Ok(())
    }
}

fn already_settled(
    pinned: AttemptKey,
    submitted: AttemptKey,
    delivery: Delivery,
) -> Result<bool, Error> {
    if pinned != submitted {
        return Err(Error::WrongAttempt);
    }
    match delivery {
        Delivery::Unsettled => Ok(false),
        Delivery::Replay => Ok(true),
        Delivery::Conflict => Err(Error::ConflictingReplay),
    }
}

fn accepts(
    job: PinnedJob<'_>,
    current: Current<'_>,
    unit: &MultibuildName,
    evidence: Option<&Sha256>,
    wanted: &Sha256,
) -> bool {
    let latest = current.latest_jobs.get(unit);
    permits_unit(
        latest.is_some_and(|&id| id > job.key.job_id),
        job.plan_id == current.plan_id,
        evidence == Some(wanted),
    )
}

fn permits_unit(newer_result: bool, same_plan: bool, matching_signature: bool) -> bool {
    !newer_result && (same_plan || matching_signature)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn adoption_requires_freshness_and_evidence() {
        let pinned = AttemptKey {
            job_id: kani::any(),
            attempt: kani::any(),
        };
        let submitted = AttemptKey {
            job_id: kani::any(),
            attempt: kani::any(),
        };
        if already_settled(pinned, submitted, Delivery::Unsettled) == Ok(false) {
            assert_eq!(pinned, submitted);
        }
        let newer: bool = kani::any();
        let same: bool = kani::any();
        let matching: bool = kani::any();
        if newer || (!same && !matching) {
            assert!(!permits_unit(newer, same, matching));
        } else {
            assert!(permits_unit(newer, same, matching));
        }
    }
}
