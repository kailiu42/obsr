//! Election and cancellation for one architectural scheduler.

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::BuildHasher as _;
use std::time::Duration;

use anyhow::{Context as _, Result};
use obsr_db::build::{BuildError, SchedulerEpoch};
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::pool::Db;
use obsr_model::types::Arch;
use tokio_util::sync::CancellationToken;

pub(crate) struct Election {
    elector: LeaderElector,
    arch: Arch,
    name: String,
    jitter: RandomState,
}

impl Election {
    pub(crate) fn new(db: &Db, arch: &Arch) -> Self {
        Self {
            elector: LeaderElector::new(db),
            arch: arch.clone(),
            name: SchedulerEpoch::election_name(arch),
            jitter: RandomState::new(),
        }
    }

    pub(crate) async fn acquire(
        &self,
        pod: &str,
        shutdown: &CancellationToken,
    ) -> Result<Option<LeaderSession>> {
        let mut retries = 0_u64;
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(None),
                result = self.elector.acquire(&self.name, pod) => {
                    if let Some(leadership) = result.context("acquire scheduler leadership")? {
                        let epoch = SchedulerEpoch { arch: self.arch.clone(), epoch: leadership.epoch() };
                        return Ok(Some(LeaderSession { epoch, leadership }));
                    }
                }
            }
            let delay = Duration::from_millis(1_000 + self.jitter.hash_one(retries) % 4_001);
            retries = retries.wrapping_add(1);
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(None),
                () = tokio::time::sleep(delay) => {}
            }
        }
    }
}

pub(crate) struct LeaderSession {
    pub(crate) epoch: SchedulerEpoch,
    leadership: Leadership,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Exit {
    Lost,
    Shutdown,
}

impl LeaderSession {
    pub(crate) async fn run(
        &self,
        shutdown: &CancellationToken,
        work: impl Future<Output = Result<()>>,
    ) -> Result<Exit> {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => Ok(Exit::Shutdown),
            () = self.leadership.lost() => Ok(Exit::Lost),
            result = work => match result {
                Err(error) if matches!(build_error(&error), Some(BuildError::Fenced)) => Ok(Exit::Lost),
                result => result.map(|()| Exit::Shutdown),
            }
        }
    }
}

pub(crate) fn build_error(error: &anyhow::Error) -> Option<&BuildError> {
    error.chain().find_map(|cause| {
        cause.downcast_ref().or_else(|| {
            match cause.downcast_ref::<obsr_db::yocto::plans::PlanError>() {
                Some(obsr_db::yocto::plans::PlanError::Scheduler(error)) => Some(error),
                _ => None,
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{Election, Exit};
    use obsr_db::build::BuildError;
    use obsr_db::build::prpa_state::{PgPrpaState, PrpaStateRepository};
    use obsr_db::testing::{TestDb, terminate_advisory_lock_holder};
    use std::future::pending;
    use std::time::Duration;
    use tokio::time::timeout;
    use tokio_util::sync::CancellationToken;

    #[tokio::test]
    async fn a_killed_leader_drops_its_session_and_the_successor_fences_its_writes() {
        let test = TestDb::start().await;
        let db = test.db();
        let arch = "x86_64".parse().expect("valid scheduler architecture");
        let shutdown = CancellationToken::new();
        let election = Election::new(db, &arch);
        let old = election
            .acquire("first", &shutdown)
            .await
            .expect("elect original scheduler")
            .expect("test is not shutting down");
        let old_epoch = old.epoch.clone();

        assert!(
            terminate_advisory_lock_holder(&test, "leader", &election.name)
                .await
                .expect("terminate the dedicated election session")
                .is_some(),
            "the original scheduler must hold the lock"
        );
        let next = timeout(
            Duration::from_secs(6),
            election.acquire("second", &shutdown),
        )
        .await
        .expect("election should be available to the successor")
        .expect("elect successor")
        .expect("test is not shutting down");
        assert!(next.epoch.epoch > old_epoch.epoch);
        assert_eq!(
            timeout(Duration::from_secs(6), old.run(&shutdown, pending()))
                .await
                .expect("loss must interrupt a pending check")
                .expect("detect the lost session"),
            Exit::Lost
        );
        drop(old);

        let mut tx = db.pool().begin().await.expect("start stale write");
        assert!(
            matches!(
                PgPrpaState.mark_dirty(&mut tx, &old_epoch, &[]).await,
                Err(BuildError::Fenced)
            ),
            "old epochs cannot write even after dropping the session"
        );
        tx.rollback().await.expect("roll back stale write");
        let mut tx = db.pool().begin().await.expect("start successor write");
        next.epoch.fence(&mut tx).await.expect("fence successor");
        tx.commit().await.expect("commit successor write");

        shutdown.cancel();
        assert_eq!(
            next.run(&shutdown, pending())
                .await
                .expect("stop on scheduler shutdown"),
            Exit::Shutdown
        );
        drop(next);
        test.close().await;
    }
}
