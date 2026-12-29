//! Durable state machines and their JSON contract for model drift checks.

use obsr_model::{scc::RunState, types::TransferState};
use serde::{Deserialize, Serialize};

use crate::build::jobs::BuildJobState;
use crate::publish::PublishState;
use crate::sign::SignTaskState;

/// Defines the allowed inserts and state-changing updates for a persisted state.
pub trait StateMachine: Copy + Eq + 'static {
    /// Name of the PostgreSQL table.
    const MACHINE: &'static str;
    /// All persisted states.
    const STATES: &'static [Self];
    /// States assigned to newly inserted rows.
    const INITIAL: &'static [Self];
    /// Legal `(old, new)` state changes, excluding same-state writes.
    const TRANSITIONS: &'static [(Self, Self)];

    /// Returns the exact state name stored in PostgreSQL.
    fn as_str(self) -> &'static str;

    /// Parses a persisted state name, returning `None` for an unknown name.
    fn from_db_str(value: &str) -> Option<Self> {
        Self::STATES
            .iter()
            .copied()
            .find(|state| state.as_str() == value)
    }

    /// Returns whether this pair represents a legal state change.
    fn allows(from: Self, to: Self) -> bool {
        Self::TRANSITIONS.contains(&(from, to))
    }
}

impl StateMachine for RunState {
    const MACHINE: &'static str = "scc_run";
    const STATES: &'static [Self] = &[
        Self::Running,
        Self::Stable,
        Self::Observed,
        Self::Held,
        Self::Discarded,
        Self::Superseded,
        Self::GraphChanged,
        Self::Failed,
    ];
    const INITIAL: &'static [Self] = &[Self::Running];
    const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Running, Self::Stable),
        (Self::Running, Self::Observed),
        (Self::Running, Self::Held),
        (Self::Running, Self::Discarded),
        (Self::Running, Self::Superseded),
        (Self::Running, Self::GraphChanged),
        (Self::Running, Self::Failed),
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stable => "stable",
            Self::Observed => "observed",
            Self::Held => "held",
            Self::Discarded => "discarded",
            Self::Superseded => "superseded",
            Self::GraphChanged => "graph_changed",
            Self::Failed => "failed",
        }
    }
}

impl StateMachine for TransferState {
    const MACHINE: &'static str = "artifact_transfers";
    const STATES: &'static [Self] = &[
        Self::Preparing,
        Self::Verified,
        Self::Committed,
        Self::Aborted,
    ];
    const INITIAL: &'static [Self] = &[Self::Preparing];
    const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Preparing, Self::Verified),
        (Self::Preparing, Self::Aborted),
        (Self::Verified, Self::Committed),
        (Self::Verified, Self::Aborted),
    ];

    fn as_str(self) -> &'static str {
        TransferState::as_str(self)
    }
}

/// One database state machine in the transition export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionTable {
    /// Name of the PostgreSQL table.
    pub machine: String,
    /// Persisted state names.
    pub states: Vec<String>,
    /// State names allowed on insert.
    pub initial: Vec<String>,
    /// State changes as `[old, new]` pairs.
    pub transitions: Vec<[String; 2]>,
}

impl TransitionTable {
    /// Builds a lexicographically sorted table from a state machine.
    #[must_use]
    pub fn of<S: StateMachine>() -> Self {
        let names = |states: &[S]| {
            states
                .iter()
                .map(|state| state.as_str().to_owned())
                .collect()
        };
        let mut table = Self {
            machine: S::MACHINE.to_owned(),
            states: names(S::STATES),
            initial: names(S::INITIAL),
            transitions: S::TRANSITIONS
                .iter()
                .map(|&(from, to)| [from.as_str().to_owned(), to.as_str().to_owned()])
                .collect(),
        };
        table.normalize();
        table
    }

    /// Sorts the state names and pairs in place for comparison with model exports.
    pub fn normalize(&mut self) {
        self.states.sort_unstable();
        self.initial.sort_unstable();
        self.transitions.sort_unstable();
    }
}

/// Versioned JSON representation of the database state machines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionExport {
    /// Version of the JSON contract.
    pub version: u32,
    /// State machines included in the export.
    pub machines: Vec<TransitionTable>,
}

impl TransitionExport {
    /// Version emitted by [`Self::current`].
    pub const VERSION: u32 = 1;

    /// Exports the build, sign task, publication, and transfer machines in that order.
    #[must_use]
    pub fn current() -> Self {
        Self {
            version: Self::VERSION,
            machines: vec![
                TransitionTable::of::<BuildJobState>(),
                TransitionTable::of::<SignTaskState>(),
                TransitionTable::of::<PublishState>(),
                TransitionTable::of::<TransferState>(),
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fmt::Debug;

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::*;

    fn check_machine<S: StateMachine + Debug>(terminals: &[S]) {
        let states: HashSet<_> = S::STATES.iter().map(|state| state.as_str()).collect();
        assert_eq!(states.len(), S::STATES.len(), "{}", S::MACHINE);
        let mut reachable: HashSet<_> = S::INITIAL.iter().map(|state| state.as_str()).collect();
        assert_eq!(reachable.len(), S::INITIAL.len(), "{}", S::MACHINE);
        assert!(reachable.is_subset(&states), "{}", S::MACHINE);
        let mut edges = HashSet::new();
        for &(from, to) in S::TRANSITIONS {
            assert_ne!(from, to, "{}", S::MACHINE);
            assert!(
                edges.insert((from.as_str(), to.as_str())),
                "duplicate {from:?} → {to:?}"
            );
            assert!(states.contains(from.as_str()) && states.contains(to.as_str()));
            assert!(!terminals.contains(&from), "terminal source {from:?}");
        }
        loop {
            let before = reachable.len();
            for &(from, to) in S::TRANSITIONS {
                if reachable.contains(from.as_str()) {
                    reachable.insert(to.as_str());
                }
            }
            if reachable.len() == before {
                break;
            }
        }
        assert_eq!(reachable, states, "{}", S::MACHINE);
        for &state in S::STATES {
            assert_eq!(S::from_db_str(state.as_str()), Some(state));
        }
        assert_eq!(S::from_db_str("not-a-state"), None);
    }

    #[test]
    fn machines_reach_all_states_without_stutters_or_terminal_exits() {
        check_machine(&[
            BuildJobState::Done,
            BuildJobState::Cancelled,
            BuildJobState::Failed,
        ]);
        check_machine(&[
            SignTaskState::Succeeded,
            SignTaskState::Failed,
            SignTaskState::Cancelled,
        ]);
        check_machine::<PublishState>(&[]);
        check_machine(&[TransferState::Committed, TransferState::Aborted]);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            rng_seed: RngSeed::Fixed(0x4f42_5352),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn transfer_sequences_require_verification_and_keep_terminal_outcomes(
            proposals in proptest::collection::vec(
                prop_oneof![
                    Just(TransferState::Preparing),
                    Just(TransferState::Verified),
                    Just(TransferState::Committed),
                    Just(TransferState::Aborted),
                ],
                1..64,
            )
        ) {
            let mut state = TransferState::Preparing;
            let mut verified = false;
            let mut committed = false;
            for proposed in proposals {
                if TransferState::allows(state, proposed) {
                    prop_assert!(!matches!(state, TransferState::Committed | TransferState::Aborted));
                    if proposed == TransferState::Committed {
                        prop_assert!(verified, "committed without verification");
                        prop_assert!(!committed, "committed more than once");
                        committed = true;
                    } else if proposed == TransferState::Verified {
                        verified = true;
                    }
                    state = proposed;
                }
            }
        }
    }

    #[test]
    fn export_matches_the_v1_json_contract() {
        let expected = serde_json::json!({
            "version": 1,
            "machines": [
                {
                    "machine": "build_jobs",
                    "states": ["building", "cancelled", "dispatched", "done", "failed",
                               "finished", "scheduled", "signing"],
                    "initial": ["scheduled"],
                    "transitions": [
                        ["building", "cancelled"], ["building", "finished"],
                        ["building", "scheduled"], ["building", "signing"],
                        ["dispatched", "building"], ["dispatched", "cancelled"],
                        ["dispatched", "finished"], ["dispatched", "scheduled"],
                        ["dispatched", "signing"], ["finished", "cancelled"],
                        ["finished", "done"], ["finished", "failed"],
                        ["scheduled", "cancelled"], ["scheduled", "dispatched"],
                        ["scheduled", "failed"], ["signing", "cancelled"], ["signing", "finished"],
                        ["signing", "scheduled"]
                    ]
                },
                {
                    "machine": "sign_tasks",
                    "states": ["cancelled", "failed", "pending", "running", "succeeded"],
                    "initial": ["pending"],
                    "transitions": [
                        ["pending", "cancelled"], ["pending", "running"], ["running", "cancelled"],
                        ["running", "failed"], ["running", "pending"], ["running", "succeeded"]
                    ]
                },
                {
                    "machine": "published_repos",
                    "states": ["failed", "published", "publishing", "unpublished"],
                    "initial": ["publishing"],
                    "transitions": [
                        ["failed", "publishing"], ["failed", "unpublished"],
                        ["published", "publishing"], ["published", "unpublished"],
                        ["publishing", "failed"], ["publishing", "published"],
                        ["publishing", "unpublished"], ["unpublished", "publishing"]
                    ]
                },
                {
                    "machine": "artifact_transfers",
                    "states": ["aborted", "committed", "preparing", "verified"],
                    "initial": ["preparing"],
                    "transitions": [
                        ["preparing", "aborted"], ["preparing", "verified"],
                        ["verified", "aborted"], ["verified", "committed"]
                    ]
                }
            ]
        });
        let export = TransitionExport::current();
        assert_eq!(
            serde_json::to_value(&export).expect("serialize export"),
            expected
        );
        let mut decoded: TransitionExport =
            serde_json::from_value(expected).expect("deserialize model fixture");
        for machine in &mut decoded.machines {
            machine.states.reverse();
            machine.initial.reverse();
            machine.transitions.reverse();
            machine.normalize();
        }
        assert_eq!(decoded, export);
    }
}
