use crate::transitions::StateMachine;

/// The task supplies pending/running; only the terminal result survives purge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Pending,
    Running,
    Succeeded,
    Failed,
}

impl RunState {
    /// Choose the transition after a failed claim. `None` means a permanent
    /// failure; a retryable failure carries its remaining claim budget.
    pub(super) fn after_failure(remaining: Option<i32>) -> Self {
        match remaining {
            Some(1..) => Self::Pending,
            _ => Self::Failed,
        }
    }
}

impl StateMachine for RunState {
    const MACHINE: &'static str = "source_service_runs";
    const STATES: &'static [Self] = &[Self::Pending, Self::Running, Self::Succeeded, Self::Failed];
    const INITIAL: &'static [Self] = &[Self::Pending];
    const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Pending, Self::Running),
        (Self::Running, Self::Pending),
        (Self::Running, Self::Succeeded),
        (Self::Running, Self::Failed),
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn exhausted_claims_are_terminal() {
    let attempts: u8 = kani::any();
    kani::assume((1..=3).contains(&attempts));
    let retry: bool = kani::any();
    let next = RunState::after_failure(retry.then_some(3 - i32::from(attempts)));
    assert_eq!(next == RunState::Pending, retry && attempts < 3);
    assert!(RunState::allows(RunState::Running, next));
    assert!(!RunState::allows(RunState::Failed, next));
    assert!(!RunState::allows(RunState::Succeeded, next));
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn only_a_claim_can_retry_or_finish(actions in prop::collection::vec(0u8..4,1..80)) {
            let mut current=RunState::Pending;
            let mut claimed=false;
            let mut done=false;
            for action in actions {
                let next=RunState::STATES[usize::from(action)];
                let allowed=RunState::allows(current,next);
                prop_assert_eq!(allowed, !done && (claimed != (next==RunState::Running)));
                if allowed {
                    current=next;
                    claimed=next==RunState::Running;
                    done=matches!(next,RunState::Succeeded|RunState::Failed);
                }
            }
        }
    }
}
