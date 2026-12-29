//! Pure wave decisions for a bounded, generation-scoped SCC.

/// A member's current slot or a gate that stops it from being built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberState {
    /// No job has been charged for this member in the current wave.
    Unspent,
    /// The current wave slot settled successfully.
    Spent,
    /// A charged job has not settled, including while its import is pending.
    InFlight,
    /// A charged job failed or exhausted its attempts.
    Failed,
    /// No usable dependency solution is available.
    Unresolved,
    /// A dependency or other ordinary build gate prevents progress.
    Blocked,
}

/// Facts from one candidate snapshot, in ordinary deterministic dispatch order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Member {
    pub(crate) state: MemberState,
    /// The ordinary decision requests a job, ignoring this wave's spent slot.
    pub(crate) runnable: bool,
    /// Effective change against the latest successful job's actual consumption.
    ///
    /// This must respect the original rebuild policy. Use `None` when the
    /// ordinary decision is authoritative, including for a forced build.
    pub(crate) actual_diff: Option<bool>,
    /// A configured bootstrap producer has not supplied its local replacement.
    pub(crate) seed_gap: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Ready, unspent member indices in the caller's order.
    Dispatch(Vec<usize>),
    /// Recheck on settlement or a relevant input change.
    Wait,
    /// Start the next wave; the shell must solve it against a fresh snapshot.
    Advance,
    /// The candidate is a fixed point (possibly with nothing to install).
    Promote,
    /// There is runnable feedback but no wave remaining.
    Limit,
    /// Stop on the ordinary failure path, rather than hiding it as a limit.
    Failure,
}

/// Decide the next operation at a one-based wave within the captured budget.
pub(crate) fn decide(wave: u32, limit: u32, members: &[Member]) -> Decision {
    let mut dispatch = Vec::new();
    let mut in_flight = false;
    let mut obstructed = false;
    let mut feedback = false;

    for (index, member) in members.iter().enumerate() {
        let dirty = member.actual_diff.unwrap_or(member.runnable);
        let ready = member.runnable && dirty;
        obstructed |= member.seed_gap || dirty;
        match member.state {
            MemberState::Failed => return Decision::Failure,
            MemberState::InFlight => in_flight = true,
            MemberState::Blocked | MemberState::Unresolved => obstructed = true,
            MemberState::Unspent if ready => dispatch.push(index),
            MemberState::Spent if ready => feedback = true,
            MemberState::Unspent | MemberState::Spent => {}
        }
    }

    if !dispatch.is_empty() {
        Decision::Dispatch(dispatch)
    } else if in_flight {
        Decision::Wait
    } else if feedback {
        // A current wave success is itself the runnable feedback witness, so
        // neither an empty wave nor a pure external wait can use the budget.
        if wave < limit {
            Decision::Advance
        } else {
            Decision::Limit
        }
    } else if obstructed {
        Decision::Wait
    } else {
        Decision::Promote
    }
}

#[cfg(any(test, kani))]
mod verification;
