//! Best-effort daemon status reporting, independent of role readiness.

use std::future;
use std::time::Duration;

use obsr_config::sections::RedisConfig;
use obsr_db::redis::{
    DaemonHeartbeat, DaemonKind, DaemonState, Redis, RedisConnection, RedisOp, RedisOptions,
    SchedulerStats, best_effort,
};
use obsr_model::types::Arch;
use obsr_scheduler::status::{LeaderStatus, SchedulerStatus};
use tokio::sync::{oneshot, watch};
use tokio::time::{self, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

pub(super) const DEFAULT_INTERVAL: Duration = Duration::from_secs(15);

pub(super) struct DaemonIdentity {
    pub(super) kind: DaemonKind,
    pub(super) arch: Option<Arch>,
    pub(super) instance: String,
    pub(super) started_at: u64,
}

pub(super) enum StateSource {
    Running,
    // The role can report standby while the scheduler is still being constructed.
    StartingScheduler(oneshot::Receiver<watch::Receiver<SchedulerStatus>>),
    Scheduler(watch::Receiver<SchedulerStatus>),
}

impl StateSource {
    async fn changed(&mut self) {
        match self {
            Self::Running => future::pending().await,
            Self::StartingScheduler(status) => {
                *self = status.await.map_or(Self::Running, Self::Scheduler);
            }
            Self::Scheduler(status) => {
                if status.changed().await.is_err() {
                    *self = Self::Running;
                }
            }
        }
    }

    fn status(&mut self) -> SchedulerStatus {
        match self {
            Self::Running | Self::StartingScheduler(_) => SchedulerStatus::Standby,
            Self::Scheduler(status) => *status.borrow_and_update(),
        }
    }
}

pub(super) fn configure(config: Option<&RedisConfig>, kind: DaemonKind) -> Option<Redis> {
    let config = config?;
    match Redis::with_connection(
        &RedisConnection::from(config),
        RedisOptions {
            heartbeat_interval: DEFAULT_INTERVAL,
            ..RedisOptions::default()
        },
    ) {
        Ok(redis) => Some(redis),
        Err(error) => {
            tracing::warn!(
                daemon = kind.as_str(),
                kind = ?error.kind(),
                "Valkey could not be configured; daemon status reporting is disabled"
            );
            None
        }
    }
}

pub(super) async fn run_role(
    redis: Option<&Redis>,
    kind: DaemonKind,
    started_at: u64,
    interval: Duration,
    shutdown: &CancellationToken,
) {
    let Some(redis) = redis else { return };
    let instance = match super::instance_name().await {
        Ok(instance) => instance,
        Err(error) => {
            tracing::warn!(
                daemon = kind.as_str(),
                %error,
                "could not determine instance name; daemon status reporting is disabled"
            );
            return;
        }
    };
    run(
        Some(redis),
        DaemonIdentity {
            kind,
            arch: None,
            instance,
            started_at,
        },
        StateSource::Running,
        interval,
        shutdown,
    )
    .await;
}

pub(super) async fn run(
    redis: Option<&Redis>,
    identity: DaemonIdentity,
    mut source: StateSource,
    interval: Duration,
    shutdown: &CancellationToken,
) {
    let Some(redis) = redis else { return };
    if shutdown.is_cancelled() {
        return;
    }
    let mut heartbeat = DaemonHeartbeat {
        kind: identity.kind,
        arch: identity.arch,
        instance: identity.instance,
        started_at: identity.started_at,
        state: DaemonState::Running,
        scheduler: None,
    };
    let mut ticks = time::interval_at(Instant::now() + interval, interval);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut tick = true;
    loop {
        let (state, stats) = daemon_status(source.status());
        if tick
            || heartbeat.state != state
            || heartbeat.scheduler.as_ref().map(|stats| stats.epoch)
                != stats.as_ref().map(|stats| stats.epoch)
        {
            heartbeat.state = state;
            heartbeat.scheduler = stats;
            best_effort(
                RedisOp::SetDaemonHeartbeat,
                redis.set_daemon_heartbeat(&heartbeat).await,
            );
        }
        tick = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            _ = ticks.tick() => true,
            () = source.changed() => false,
        };
    }
    // Let any in-flight refresh finish before unregistering this instance.
    best_effort(
        RedisOp::RemoveDaemonHeartbeat,
        redis.remove_daemon_heartbeat(&heartbeat).await,
    );
}

fn daemon_status(status: SchedulerStatus) -> (DaemonState, Option<SchedulerStats>) {
    let SchedulerStatus::Leader(LeaderStatus {
        epoch,
        booting,
        high,
        med,
        low,
        next,
        notready,
        buildavg,
        ..
    }) = status
    else {
        return (DaemonState::Running, None);
    };
    let state = if booting {
        DaemonState::Booting
    } else {
        DaemonState::Running
    };
    let stats = SchedulerStats {
        epoch,
        high,
        med,
        low,
        next,
        notready,
        buildavg,
    };
    (state, Some(stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_db::{redis::DaemonStatus, testing::TestRedis};
    use tokio::net::TcpListener;

    const DEADLINE: Duration = Duration::from_secs(3);
    // Longer than the test deadline so an observation cannot come from a periodic refresh.
    const ON_CHANGE_ONLY: Duration = Duration::from_secs(60);

    fn identity() -> DaemonIdentity {
        DaemonIdentity {
            kind: DaemonKind::Publisher,
            arch: None,
            instance: "backend-0".to_owned(),
            started_at: 42,
        }
    }

    async fn observe(
        redis: &Redis,
        predicate: impl Fn(&DaemonHeartbeat) -> bool,
    ) -> DaemonHeartbeat {
        time::timeout(DEADLINE, async {
            loop {
                if let Some(instance) = redis
                    .daemon_snapshot()
                    .await
                    .expect("read daemon snapshot")
                    .into_iter()
                    .flat_map(|status| status.instances)
                    .find(&predicate)
                {
                    return instance;
                }
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("heartbeat did not reach expected state")
    }

    async fn assert_dead(redis: &Redis, kind: DaemonKind) {
        let snapshot = redis.daemon_snapshot().await.expect("read daemon snapshot");
        let [
            DaemonStatus {
                kind: registered,
                instances,
                ..
            },
        ] = snapshot.as_slice()
        else {
            panic!("expected exactly one registered daemon, got {snapshot:?}");
        };
        assert_eq!(*registered, kind);
        assert!(instances.is_empty(), "shutdown left a live daemon");
    }

    #[tokio::test]
    async fn refreshes_and_unregisters_a_daemon() {
        let fixture = TestRedis::start().await;
        let redis = fixture.redis();
        let shutdown = CancellationToken::new();
        tokio::join!(
            run(
                Some(redis),
                identity(),
                StateSource::Running,
                Duration::from_millis(100),
                &shutdown,
            ),
            async {
                let first = observe(redis, |_| true).await;
                assert_eq!(first.kind, DaemonKind::Publisher);
                assert_eq!(first.started_at, 42);
                redis
                    .remove_daemon_heartbeat(&first)
                    .await
                    .expect("remove heartbeat to make refresh observable");
                let refreshed = observe(redis, |_| true).await;
                assert_eq!(refreshed, first);
                shutdown.cancel();
            },
        );
        assert_dead(redis, DaemonKind::Publisher).await;
        fixture.close().await;
    }

    #[tokio::test]
    async fn publishes_initial_standby_and_scheduler_phase_changes_without_waiting_for_tick() {
        let fixture = TestRedis::start().await;
        let redis = fixture.redis();
        let shutdown = CancellationToken::new();
        let (attach, starting) = oneshot::channel();
        let (state, status) = watch::channel(SchedulerStatus::Standby);
        let arch: Arch = "x86_64".parse().expect("parse test architecture");
        tokio::join!(
            run(
                Some(redis),
                DaemonIdentity {
                    kind: DaemonKind::Scheduler,
                    arch: Some(arch.clone()),
                    ..identity()
                },
                StateSource::StartingScheduler(starting),
                ON_CHANGE_ONLY,
                &shutdown,
            ),
            async {
                let standby = observe(redis, |hb| hb.scheduler.is_none()).await;
                assert_eq!(standby.kind, DaemonKind::Scheduler);
                assert_eq!(standby.arch.as_ref(), Some(&arch));
                assert_eq!(standby.state, DaemonState::Running);
                assert!(attach.send(status).is_ok(), "attach scheduler watch");

                let mut leader = LeaderStatus {
                    epoch: 23,
                    booting: true,
                    high: 0,
                    med: 0,
                    low: 0,
                    next: 0,
                    notready: 0,
                    oldest_queued_at: None,
                    buildavg: 1200.0,
                };
                state.send_replace(SchedulerStatus::Leader(leader));
                let booting = observe(redis, |hb| hb.state == DaemonState::Booting).await;
                assert_eq!(booting.scheduler.expect("booting leader stats").epoch, 23);

                leader.booting = false;
                leader.high = 1;
                leader.med = 2;
                leader.low = 3;
                leader.next = 4;
                leader.notready = 5;
                leader.buildavg = 1140.0;
                state.send_replace(SchedulerStatus::Leader(leader));
                let running = observe(redis, |hb| hb.state == DaemonState::Running).await;
                assert_eq!(
                    running.scheduler,
                    Some(SchedulerStats {
                        epoch: 23,
                        high: 1,
                        med: 2,
                        low: 3,
                        next: 4,
                        notready: 5,
                        buildavg: 1140.0,
                    }),
                );

                leader.epoch = 24;
                state.send_replace(SchedulerStatus::Leader(leader));
                observe(redis, |hb| {
                    hb.scheduler.as_ref().is_some_and(|stats| stats.epoch == 24)
                })
                .await;

                state.send_replace(SchedulerStatus::Standby);
                observe(redis, |hb| hb.scheduler.is_none()).await;
                shutdown.cancel();
            },
        );
        assert_dead(redis, DaemonKind::Scheduler).await;
        fixture.close().await;
    }

    #[tokio::test]
    async fn absent_redis_does_not_wait_for_shutdown() {
        time::timeout(
            Duration::ZERO,
            run(
                None,
                identity(),
                StateSource::Running,
                DEFAULT_INTERVAL,
                &CancellationToken::new(),
            ),
        )
        .await
        .expect("a disabled heartbeat must finish independently of shutdown");
    }

    #[tokio::test]
    async fn unresponsive_valkey_does_not_prevent_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a nonresponding Valkey endpoint");
        let address = listener.local_addr().expect("get fixture listen address");
        let redis = Redis::new(
            format!("redis://{address}/").as_str(),
            RedisOptions {
                command_timeout: Duration::from_millis(50),
                ..RedisOptions::default()
            },
        )
        .expect("construct the lazy Valkey client");
        let shutdown = CancellationToken::new();
        let ((), _peer) = time::timeout(DEADLINE, async {
            tokio::join!(
                run(
                    Some(&redis),
                    identity(),
                    StateSource::Running,
                    DEFAULT_INTERVAL,
                    &shutdown,
                ),
                async {
                    // Accept the connection but never implement the Valkey protocol.
                    let (peer, _) = listener
                        .accept()
                        .await
                        .expect("accept heartbeat connection");
                    shutdown.cancel();
                    peer
                },
            )
        })
        .await
        .expect("an unresponsive Valkey must not stall heartbeat shutdown");
    }
}
