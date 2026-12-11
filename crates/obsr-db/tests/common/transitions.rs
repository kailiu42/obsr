use std::collections::BTreeSet;
use std::panic::Location;

use obsr_db::pool::Db;
use obsr_db::testing::{RecordedTransition, TransitionRecorder};
use obsr_db::transitions::StateMachine;

pub struct Trace {
    recorder: TransitionRecorder,
    seen: Vec<RecordedTransition>,
}

impl Trace {
    pub async fn install(db: &Db) -> Self {
        Self {
            recorder: TransitionRecorder::install(db)
                .await
                .expect("install transition recorder"),
            seen: Vec::new(),
        }
    }

    #[track_caller]
    pub fn expect<'a>(
        &'a mut self,
        expected: &'a [(&str, Option<&str>, &str)],
    ) -> impl Future<Output = ()> + 'a {
        let caller = Location::caller();
        async move {
            let rows = self.recorder.take().await.expect("drain transition trace");
            for row in &rows {
                assert!(
                    row.is_allowed(),
                    "{caller}: out-of-table transition: {row:?}"
                );
            }
            let mut actual: Vec<_> = rows
                .iter()
                .map(|row| (row.machine.as_str(), row.from.as_deref(), row.to.as_str()))
                .collect();
            actual.sort_unstable();
            let mut expected = expected.to_vec();
            expected.sort_unstable();
            assert_eq!(actual, expected, "{caller}");
            self.seen.extend(rows);
        }
    }

    pub fn assert_complete<S: StateMachine>(&self) {
        let (initial, edges): (BTreeSet<_>, BTreeSet<_>) = (
            self.seen
                .iter()
                .filter(|row| row.machine == S::MACHINE && row.from.is_none())
                .map(|row| row.to.as_str())
                .collect(),
            self.seen
                .iter()
                .filter(|row| row.machine == S::MACHINE)
                .filter_map(|row| Some((row.from.as_deref()?, row.to.as_str())))
                .collect(),
        );
        assert_eq!(
            initial,
            S::INITIAL.iter().map(|state| state.as_str()).collect(),
            "{} insertions",
            S::MACHINE
        );
        assert_eq!(
            edges,
            S::TRANSITIONS
                .iter()
                .map(|&(from, to)| (from.as_str(), to.as_str()))
                .collect(),
            "{} transitions",
            S::MACHINE
        );
    }
}
