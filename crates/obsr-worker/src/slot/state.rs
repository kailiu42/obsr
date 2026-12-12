//! The dispatcher owns the fence. Local cancellation is monotonic, including
//! across a connection handover; it never revokes an accepted commit.

use obsr_proto::worker::v1::{CancelMode, JobOutcome};

pub(crate) fn allowed(mode: CancelMode, outcome: JobOutcome) -> bool {
    match mode {
        CancelMode::Unspecified => true,
        CancelMode::Badhost => outcome == JobOutcome::Badhost,
        CancelMode::Kill => outcome == JobOutcome::Failed,
        CancelMode::Discard => false,
    }
}

pub(super) fn strengthen(current: &mut CancelMode, next: CancelMode) -> bool {
    use CancelMode::{Badhost, Discard, Kill, Unspecified};
    let stronger = matches!(
        (*current, next),
        (Unspecified, Badhost | Kill | Discard) | (Badhost, Kill | Discard) | (Kill, Discard)
    );
    if stronger {
        *current = next;
    }
    stronger
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Effect {
    Stage(JobOutcome),
    Commit(JobOutcome),
    Report(JobOutcome, bool),
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Event {
    Cancel(CancelMode),
    Staged,
    Accepted,
    Fenced,
    Mismatch,
}

pub(super) struct Publication {
    informed: CancelMode,
    pub effect: Effect,
}

impl Publication {
    pub fn new(outcome: JobOutcome) -> Self {
        Self {
            informed: CancelMode::Unspecified,
            effect: Effect::Stage(outcome),
        }
    }

    pub fn step(&mut self, event: Event) {
        use Effect::{Commit, Report, Stage};
        use JobOutcome::{Badhost, Failed};
        self.effect = match (self.effect, event) {
            (Report(..), _) => return,
            // W3: a positive reply wins even if a cancellation arrived in flight.
            (Commit(outcome), Event::Accepted) => Report(outcome, true),
            (_, Event::Mismatch) => Report(Badhost, false),
            // W4/W5: only a stronger cancellation can permit a different submission.
            (_, Event::Cancel(mode)) if strengthen(&mut self.informed, mode) => match mode {
                CancelMode::Kill => Stage(Failed),
                CancelMode::Badhost => Stage(Badhost),
                CancelMode::Discard => Report(Failed, false),
                CancelMode::Unspecified => unreachable!(),
            },
            (Stage(outcome), Event::Staged) => Commit(outcome),
            (Stage(outcome) | Commit(outcome), Event::Fenced) => Report(outcome, false),
            _ => return,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn only_permitted_commits_and_terminal_report(events in prop::collection::vec(0u8..7, 1..64)) {
            let mut state = Publication::new(JobOutcome::Succeeded);
            let mut strongest = 0;
            for code in events {
                let before = state.effect;
                let event = match code {
                    0 => Event::Staged,
                    1 => Event::Cancel(CancelMode::Badhost),
                    2 => Event::Cancel(CancelMode::Kill),
                    3 => Event::Cancel(CancelMode::Discard),
                    4 => Event::Accepted,
                    5 => Event::Fenced,
                    _ => Event::Mismatch,
                };
                state.step(event);
                if matches!(before, Effect::Report(..)) {
                    prop_assert_eq!(state.effect, before);
                    continue;
                }
                if (1..=3).contains(&code) { strongest = strongest.max(code); }
                if let Effect::Commit(outcome) = state.effect {
                    let allowed = [JobOutcome::Succeeded,JobOutcome::Badhost,JobOutcome::Failed];
                    prop_assert_eq!(allowed.get(strongest as usize),Some(&outcome));
                }
                if strongest == 3 || code == 5 {
                    prop_assert!(matches!(state.effect,Effect::Report(_,false)));
                }
                if let Effect::Report(outcome,true) = state.effect {
                    prop_assert_eq!(before, Effect::Commit(outcome));
                    prop_assert_eq!(code, 4);
                }
            }
        }
    }
}
