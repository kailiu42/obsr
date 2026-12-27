//! The dispatcher owns the fence. Local cancellation is monotonic, including
//! across a connection handover; it never revokes an accepted commit.

use obsr_proto::worker::v1::{CancelMode, JobOutcome};

use crate::upload::ResultKind;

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

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Effect<'a> {
    Stage(ResultKind<'a>),
    Commit(ResultKind<'a>),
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

pub(super) struct Publication<'a> {
    informed: CancelMode,
    pub effect: Effect<'a>,
}

impl<'a> Publication<'a> {
    pub fn new(kind: ResultKind<'a>) -> Self {
        Self {
            informed: CancelMode::Unspecified,
            effect: Effect::Stage(kind),
        }
    }

    pub fn step(&mut self, event: Event) {
        use Effect::{Commit, Report, Stage};
        use JobOutcome::{Badhost, Failed};
        use ResultKind::Outcome;
        self.effect = match (self.effect, event) {
            (Report(..), _) => return,
            // W3: a positive reply wins even if a cancellation arrived in flight.
            (Commit(kind), Event::Accepted) => Report(kind.outcome(), true),
            (_, Event::Mismatch) => Report(Badhost, false),
            // W4/W5: only a stronger cancellation can permit a different submission.
            (Stage(kind) | Commit(kind), Event::Cancel(mode))
                if strengthen(&mut self.informed, mode) =>
            {
                let replacement = |outcome| match kind {
                    ResultKind::Yocto { .. } => ResultKind::Yocto {
                        outcome,
                        output: None,
                    },
                    _ => Outcome(outcome),
                };
                match mode {
                    CancelMode::Kill => Stage(replacement(Failed)),
                    CancelMode::Badhost => Stage(replacement(Badhost)),
                    CancelMode::Discard => Report(Failed, false),
                    CancelMode::Unspecified => unreachable!(),
                }
            }
            (Stage(kind), Event::Staged) => Commit(kind),
            (Stage(kind) | Commit(kind), Event::Fenced) => Report(kind.outcome(), false),
            _ => return,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_proto::worker::v1::{BootFailure, YoctoBuildOutput};
    use proptest::prelude::*;

    #[test]
    fn cancellation_replaces_a_project_failure_even_when_outcome_stays_failed() {
        let project_failure = ResultKind::ProjectBootFailure(BootFailure::Session);
        let mut state = Publication::new(project_failure);
        state.step(Event::Staged);
        assert_eq!(state.effect, Effect::Commit(project_failure));

        state.step(Event::Cancel(CancelMode::Kill));
        assert_eq!(
            state.effect,
            Effect::Stage(ResultKind::Outcome(JobOutcome::Failed)),
        );
        state.step(Event::Staged);
        assert_eq!(
            state.effect,
            Effect::Commit(ResultKind::Outcome(JobOutcome::Failed)),
        );
    }

    #[test]
    fn acknowledged_project_failure_survives_a_late_cancellation() {
        let mut state = Publication::new(ResultKind::ProjectBootFailure(BootFailure::Launch));
        state.step(Event::Staged);
        state.step(Event::Accepted);
        state.step(Event::Cancel(CancelMode::Discard));
        assert_eq!(state.effect, Effect::Report(JobOutcome::Failed, true));
    }

    #[test]
    fn yocto_cancellation_replaces_an_unacknowledged_manifest_without_downgrading() {
        let output = YoctoBuildOutput::default();
        let original = ResultKind::Yocto {
            outcome: JobOutcome::Failed,
            output: Some(&output),
        };
        for (mode, outcome) in [
            (CancelMode::Kill, JobOutcome::Failed),
            (CancelMode::Badhost, JobOutcome::Badhost),
        ] {
            let mut state = Publication::new(original);
            state.step(Event::Staged);
            state.step(Event::Cancel(mode));
            let replacement = ResultKind::Yocto {
                outcome,
                output: None,
            };
            assert_eq!(state.effect, Effect::Stage(replacement));
            state.step(Event::Staged);
            assert_eq!(state.effect, Effect::Commit(replacement));
            state.step(Event::Cancel(CancelMode::Discard));
            assert_eq!(state.effect, Effect::Report(JobOutcome::Failed, false));
        }
    }

    proptest! {
        #[test]
        fn only_permitted_commits_and_terminal_report(events in prop::collection::vec(0u8..7, 1..64)) {
            let mut state = Publication::new(ResultKind::Outcome(JobOutcome::Succeeded));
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
                if let Effect::Commit(kind) = state.effect {
                    let allowed = [JobOutcome::Succeeded,JobOutcome::Badhost,JobOutcome::Failed];
                    prop_assert_eq!(allowed.get(strongest as usize),Some(&kind.outcome()));
                }
                if strongest == 3 || code == 5 {
                    prop_assert!(matches!(state.effect,Effect::Report(_,false)));
                }
                if let Effect::Report(outcome,true) = state.effect {
                    prop_assert_eq!(before, Effect::Commit(ResultKind::Outcome(outcome)));
                    prop_assert_eq!(code, 4);
                }
            }
        }
    }
}
