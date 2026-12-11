//! Session-based PostgreSQL leader election with transactional epoch fencing.

use std::time::Duration;

use metrics::Gauge;
use sqlx::PgTransaction;
use tokio::task::JoinHandle;
use tokio::time;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::advisory::{self, SessionLock};
use crate::pool::Db;

const LEADER_NAMESPACE: &str = "leader";
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Attempts election on dedicated PostgreSQL sessions, outside the service pool.
#[derive(Clone, Debug)]
pub struct LeaderElector {
    db: Db,
}

impl LeaderElector {
    /// Creates an elector using the database's direct connection options.
    #[must_use]
    pub fn new(db: &Db) -> Self {
        Self { db: db.clone() }
    }

    /// Tries to become leader for a bounded, service-defined name used in metrics.
    ///
    /// Returns `None` if another session holds the advisory lock. Once the lock
    /// is acquired, election waits for any previous leader's fenced writes.
    ///
    /// # Errors
    ///
    /// Returns the database error if the lock or the new epoch cannot be acquired.
    pub async fn acquire(
        &self,
        name: &str,
        holder: &str,
    ) -> Result<Option<Leadership>, sqlx::Error> {
        let Some(mut session) =
            advisory::try_session_lock(&self.db, LEADER_NAMESPACE, name).await?
        else {
            return Ok(None);
        };
        let epoch = sqlx::query_scalar!(
            "INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
             VALUES ($1, 1, $2, clock_timestamp())
             ON CONFLICT (name) DO UPDATE
             SET epoch = leader_epochs.epoch + 1,
                 holder = EXCLUDED.holder,
                 acquired_at = clock_timestamp()
             RETURNING epoch AS \"epoch!\"",
            name,
            holder,
        )
        .fetch_one(session.connection())
        .await?;

        let lost = CancellationToken::new();
        let gauge = metrics::gauge!("obsr_db_leader_is_leader", "name" => name.to_owned());
        let exit = MonitorExit::new(lost.clone(), gauge);
        let monitor = tokio::spawn(monitor_session(session, exit));
        Ok(Some(Leadership {
            epoch,
            lost,
            monitor,
        }))
    }
}

/// Leadership for one epoch; dropping it closes the session and relinquishes election.
#[derive(Debug)]
#[must_use = "dropping leadership relinquishes the election lock"]
pub struct Leadership {
    epoch: i64,
    lost: CancellationToken,
    monitor: JoinHandle<()>,
}

impl Leadership {
    /// Returns the epoch to pass to [`fence`] before every leader-only write.
    #[must_use]
    pub fn epoch(&self) -> i64 {
        self.epoch
    }

    /// Waits until the dedicated session is unusable or its monitor has stopped.
    pub async fn lost(&self) {
        self.lost.cancelled().await;
    }
}

impl Drop for Leadership {
    fn drop(&mut self) {
        self.lost.cancel();
        // Aborting drops the owned socket even if the task is waiting for a probe.
        self.monitor.abort();
    }
}

/// Failure to fence a leader-only write.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FenceError {
    /// The epoch is stale or the election has no known leader.
    #[error("leader epoch no longer matches")]
    Fenced,
    /// PostgreSQL could not check or lock the epoch row.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Checks and locks an election epoch until the same write transaction ends.
///
/// Run this before leader-only writes. A successor cannot advance the epoch
/// while this transaction holds the row's shared lock.
///
/// # Errors
///
/// [`FenceError::Fenced`] means the caller must abort the write and step down
/// immediately. A database error also leaves the write unauthorized.
pub async fn fence(tx: &mut PgTransaction<'_>, name: &str, epoch: i64) -> Result<(), FenceError> {
    let matched = sqlx::query_scalar!(
        "SELECT epoch FROM leader_epochs WHERE name = $1 AND epoch = $2 FOR SHARE",
        name,
        epoch,
    )
    .fetch_optional(&mut **tx)
    .await?;
    matched.map(|_| ()).ok_or(FenceError::Fenced)
}

struct MonitorExit {
    _lost: DropGuard,
    gauge: Gauge,
}

impl MonitorExit {
    fn new(lost: CancellationToken, gauge: Gauge) -> Self {
        // A local successor can start before the old process task notices loss.
        // Count active monitors so the old monitor cannot clear the successor's gauge.
        gauge.increment(1.0);
        Self {
            _lost: lost.drop_guard(),
            gauge,
        }
    }
}

impl Drop for MonitorExit {
    fn drop(&mut self) {
        self.gauge.decrement(1.0);
    }
}

async fn monitor_session(mut session: SessionLock, exit: MonitorExit) {
    loop {
        time::sleep(PROBE_INTERVAL).await;
        match time::timeout(
            PROBE_TIMEOUT,
            sqlx::query_scalar!("SELECT 1 AS probe").fetch_one(session.connection()),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                tracing::warn!(%error, "leadership session probe failed");
                break;
            }
            Err(_) => {
                tracing::warn!("leadership session probe timed out");
                break;
            }
        }
    }
    drop(session);
    drop(exit);
}
