use obsr_db::build::jobs::BuildJobState;

/// The session's view of a single assignment, not the durable job record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Phase {
    /// No assignment has been sent.
    Unassigned,
    /// Sent but not yet acknowledged by a start or finish report.
    Assigned,
    /// A start report has been accepted.
    Running,
    /// The assignment no longer owns a lease; a new claim starts a new phase.
    Retired,
}

/// An event applied to a session assignment after any required durable operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Event {
    /// Send a newly claimed attempt.
    Claim,
    /// Accept a start report for a pending assignment.
    Start,
    /// Extend an existing lease.
    Renew,
    /// Replace the lease without changing the attempt's durable state.
    Handover,
    /// Forward a cancellation without releasing the lease.
    Cancel,
    /// Observe an accepted result commit.
    Commit,
    /// Accept a finish report without a result commit.
    Release,
    /// Recover an expired lease.
    Reap,
}

impl Phase {
    /// Advances the local phase, or returns `None` for an invalid event.
    #[must_use]
    pub const fn step(self, event: Event) -> Option<Self> {
        match (self, event) {
            (Self::Unassigned, Event::Claim) => Some(Self::Assigned),
            (Self::Assigned, Event::Start) => Some(Self::Running),
            (Self::Assigned | Self::Running, Event::Renew | Event::Handover | Event::Cancel) => {
                Some(self)
            }
            (Self::Assigned | Self::Running, Event::Commit | Event::Release | Event::Reap) => {
                Some(Self::Retired)
            }
            _ => None,
        }
    }

    /// Whether the worker's reported free slots may still include this assignment.
    #[must_use]
    pub const fn is_pending(self) -> bool {
        matches!(self, Self::Assigned)
    }

    /// Reconstructs the assignment phase on resume, only for states with a lease.
    #[must_use]
    pub const fn from_active_state(state: BuildJobState) -> Option<Self> {
        match state {
            BuildJobState::Dispatched => Some(Self::Assigned),
            BuildJobState::Building => Some(Self::Running),
            _ => None,
        }
    }
}

/// Allowed local `(before, event, after)` triples, including phase-preserving events.
pub const PHASE_TRANSITIONS: &[(Phase, Event, Phase)] = &[
    (Phase::Unassigned, Event::Claim, Phase::Assigned),
    (Phase::Assigned, Event::Start, Phase::Running),
    (Phase::Assigned, Event::Renew, Phase::Assigned),
    (Phase::Assigned, Event::Handover, Phase::Assigned),
    (Phase::Assigned, Event::Cancel, Phase::Assigned),
    (Phase::Assigned, Event::Commit, Phase::Retired),
    (Phase::Assigned, Event::Release, Phase::Retired),
    (Phase::Assigned, Event::Reap, Phase::Retired),
    (Phase::Running, Event::Renew, Phase::Running),
    (Phase::Running, Event::Handover, Phase::Running),
    (Phase::Running, Event::Cancel, Phase::Running),
    (Phase::Running, Event::Commit, Phase::Retired),
    (Phase::Running, Event::Release, Phase::Retired),
    (Phase::Running, Event::Reap, Phase::Retired),
];

/// Projects an allowed local event to its possible durable state changes.
///
/// Renewal, handover, and cancellation of a live job update lease metadata
/// without changing its durable state. Retirement has multiple possible
/// destinations because the durable row also records the outcome and cancellation.
#[must_use]
pub const fn db_edges(phase: Phase, event: Event) -> &'static [(BuildJobState, BuildJobState)] {
    use BuildJobState::{Building, Cancelled, Dispatched, Finished, Scheduled, Signing};

    match (phase, event) {
        (Phase::Unassigned, Event::Claim) => &[(Scheduled, Dispatched)],
        (Phase::Assigned, Event::Start) => &[(Dispatched, Building)],
        (Phase::Assigned, Event::Commit) => &[
            (Dispatched, Scheduled),
            (Dispatched, Signing),
            (Dispatched, Finished),
        ],
        (Phase::Running, Event::Commit) => &[
            (Building, Scheduled),
            (Building, Signing),
            (Building, Finished),
        ],
        (Phase::Assigned, Event::Release | Event::Reap) => {
            &[(Dispatched, Scheduled), (Dispatched, Cancelled)]
        }
        (Phase::Running, Event::Release | Event::Reap) => {
            &[(Building, Scheduled), (Building, Cancelled)]
        }
        _ => &[],
    }
}
