#![cfg(feature = "testing")]

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Result;
use obsr_backend::diagnostics::v1::{Diagnostics, SchedulerQueueAge, SourceState};
use obsr_backend::testing::TestBuildInfoServer;
use obsr_backend::{Backend, BuildInfoService, BuildInfoSubject};
use obsr_db::build::diagnostics::{
    DecisionEvidence, DecisionInput, SchedulerReason, store_decisions,
};
use obsr_db::build::prpa_state::{
    PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
};
use obsr_db::build::{BuildError, SchedulerEpoch, resolve_target};
use obsr_db::leader::LeaderElector;
use obsr_db::redis::{DaemonHeartbeat, DaemonKind, DaemonState, SchedulerStats};
use obsr_db::testing::{TestDb, TestRedis};
use obsr_model::types::{MultibuildName, PackageCode, Prpa, RepoStateCode, Rev};
use obsr_model::xml::BuildInfo;
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

async fn seed_target(pool: &PgPool) -> Result<()> {
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "WITH project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Build', src.id, repo.id FROM storage_shards src CROSS JOIN storage_shards repo
             WHERE src.kind = 'src' AND repo.kind = 'repo' RETURNING id
         ), repo AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM project RETURNING id
         )
         INSERT INTO repository_architectures SELECT id, 'x86_64', 0 FROM repo",
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn side_effects(pool: &PgPool) -> Result<(i64, i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT (SELECT count(*) FROM build_jobs),
                (SELECT count(*) FROM events),
                (SELECT count(*) FROM scheduler_decisions)",
    )
    .fetch_one(pool)
    .await?)
}

#[tokio::test]
async fn explain_uses_one_exact_decision_and_never_rechecks() -> Result<()> {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    seed_target(pool).await?;
    let prpa: Prpa = "Build/standard/x86_64".parse()?;
    let package: MultibuildName = "app:devel".parse()?;
    let target = resolve_target(&mut *pool.acquire().await?, &prpa)
        .await?
        .expect("fixture target");
    let buildinfo_server = TestBuildInfoServer::start(|call| {
        assert_eq!(call.prpa.to_string(), "Build/standard/x86_64");
        assert_eq!(
            call.subject,
            BuildInfoSubject::Package("app:devel".parse().expect("fixture package")),
        );
        assert!(call.upload.is_none() && !call.debug && !call.internal);
        let mut info = BuildInfo::default();
        info.error = Some("not part of the safe projection".to_owned());
        Ok(info)
    })
    .await?;
    let buildinfo = BuildInfoService::new(
        BTreeMap::from([(prpa.arch().to_string(), buildinfo_server.endpoint().clone())]),
        buildinfo_server.token_path(),
    )?;
    let backend = Backend::connect(db.db().clone(), buildinfo_server.token_path())?;
    let diagnostics = Diagnostics::new(&backend, Some(&buildinfo), "diagnostic-explain");
    let leader = LeaderElector::new(db.db())
        .acquire(&SchedulerEpoch::election_name(prpa.arch()), "explain")
        .await?
        .expect("first election");
    let epoch = SchedulerEpoch {
        arch: prpa.arch().clone(),
        epoch: leader.epoch(),
    };
    let rev = Rev::new(2);
    let input = DecisionInput {
        rev,
        version: "a".repeat(64).parse()?,
    };
    let reasons = [
        SchedulerReason::BlockedBy {
            repository_id: target.repository_id,
            package: "base".parse()?,
        },
        SchedulerReason::MissingProvider {
            capability: "libfixture".to_owned(),
            constraint: Some(">= 2".to_owned()),
        },
    ];
    let mut update = PrpaStateUpdate {
        state: RepoStateCode::Building,
        details: None,
        dirty: false,
        packstatus: PackStatusSnapshot {
            format: 1,
            packages: BTreeMap::from([(
                package.clone(),
                PackageStatus {
                    code: PackageCode::Unresolvable,
                    details: None,
                },
            )]),
        },
        lastcheck: Some(json!({
            "diagnostics_v1": { (package.as_str()): { "rev": rev, "version": input.version } }
        })),
    };
    let mut tx = pool.begin().await?;
    store_decisions(
        &mut tx,
        &epoch,
        &target,
        None,
        &update,
        &BTreeMap::from([(
            package.clone(),
            DecisionEvidence {
                input: &input,
                reasons: &reasons,
                job: None,
            },
        )]),
    )
    .await?;
    tx.commit().await?;
    let state = PgPrpaState
        .load(&mut *pool.acquire().await?, &target)
        .await?
        .expect("saved decision");
    let baseline = side_effects(pool).await?;

    let explanation = diagnostics.explain(&prpa, &package, rev).await?;
    assert_eq!(
        explanation.data.result_code,
        Some(PackageCode::Unresolvable)
    );
    assert_eq!(
        explanation.data.input_version.as_ref(),
        Some(&input.version)
    );
    assert_eq!(explanation.data.reasons, reasons);
    assert!(
        explanation
            .data
            .current_buildinfo
            .as_ref()
            .expect("independent read")
            .calculation_failed
    );
    let wire = serde_json::to_value(&explanation)?;
    assert_eq!(wire["trace_id"], "diagnostic-explain");
    assert!(
        wire["as_of"]
            .as_str()
            .is_some_and(|value| value.ends_with('Z'))
    );
    assert!(!wire.to_string().contains("not part of the safe projection"));
    let other_rev = diagnostics.explain(&prpa, &package, Rev::new(3)).await?;
    assert!(other_rev.data.reasons.is_empty());
    assert_eq!(other_rev.data.result_code, None);
    assert_eq!(other_rev.sources[0].state, SourceState::Stale);
    assert_eq!(
        PgPrpaState
            .load(&mut *pool.acquire().await?, &target)
            .await?,
        Some(state.clone())
    );
    assert_eq!(side_effects(pool).await?, baseline);

    let replacement = DecisionInput {
        rev,
        version: "b".repeat(64).parse()?,
    };
    update.lastcheck = Some(json!({
        "diagnostics_v1": {
            (package.as_str()): { "rev": rev, "version": replacement.version }
        }
    }));
    let mut tx = pool.begin().await?;
    store_decisions(
        &mut tx,
        &epoch,
        &target,
        Some(state.generation),
        &update,
        &BTreeMap::from([(
            package.clone(),
            DecisionEvidence {
                input: &replacement,
                reasons: &[],
                job: None,
            },
        )]),
    )
    .await?;
    tx.commit().await?;
    let explained = diagnostics.explain(&prpa, &package, rev).await?;
    assert_eq!(
        explained.data.input_version.as_ref(),
        Some(&replacement.version)
    );
    assert!(
        explained.data.reasons.is_empty(),
        "do not inherit old evidence for the same rev"
    );

    sqlx::query("UPDATE scheduler_decisions SET expires_at = statement_timestamp()")
        .execute(pool)
        .await?;
    let expired = diagnostics.explain(&prpa, &package, rev).await?;
    assert!(expired.partial);
    assert_eq!(expired.sources[0].state, SourceState::Stale);
    assert_eq!(expired.data.result_code, None);
    drop(leader);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn scheduler_counts_and_age_follow_the_election_not_standby_readiness() -> Result<()> {
    let db = TestDb::start().await;
    let redis = TestRedis::start().await;
    let arch = "x86_64".parse()?;
    let backend = Backend::connect(db.db().clone(), "not-used")?.with_redis(redis.redis().clone());
    let diagnostics = Diagnostics::new(&backend, None, "diagnostic-leader");
    let elector = LeaderElector::new(db.db());
    let election = SchedulerEpoch::election_name(&arch);
    let first = elector
        .acquire(&election, "first")
        .await?
        .expect("first leader");
    let epoch = SchedulerEpoch {
        arch: arch.clone(),
        epoch: first.epoch(),
    };
    let mut heartbeat = DaemonHeartbeat {
        kind: DaemonKind::Scheduler,
        arch: Some(arch.clone()),
        instance: "first".to_owned(),
        started_at: 1,
        state: DaemonState::Running,
        scheduler: Some(SchedulerStats {
            epoch: first.epoch(),
            high: 1,
            med: 0,
            low: 0,
            next: 0,
            notready: 2,
            buildavg: 0.0,
        }),
    };
    redis.redis().set_daemon_heartbeat(&heartbeat).await?;
    let age: SchedulerQueueAge = serde_json::from_value(json!({
        "arch": arch, "epoch": epoch.epoch,
        "observed_at_unix_seconds": OffsetDateTime::now_utc().unix_timestamp(),
        "oldest_queued_age_seconds": 8
    }))?;
    let old = diagnostics
        .scheduler_queues(&arch, std::slice::from_ref(&age))
        .await?;
    assert_eq!(old.data.expect("leader queue").oldest_wait_seconds, Some(8));
    assert!(!old.partial);

    heartbeat.instance = "standby".to_owned();
    heartbeat.scheduler = None;
    redis.redis().set_daemon_heartbeat(&heartbeat).await?;
    drop(first);
    let second = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(leader) = elector.acquire(&election, "standby").await? {
                return Ok::<_, sqlx::Error>(leader);
            }
        }
    })
    .await??;
    let mut tx = db.db().pool().begin().await?;
    assert!(matches!(
        epoch.fence(&mut tx).await,
        Err(BuildError::Fenced)
    ));
    tx.rollback().await?;
    let stale = diagnostics
        .scheduler_queues(&arch, std::slice::from_ref(&age))
        .await?;
    assert_eq!(stale.sources[0].state, SourceState::Stale);
    assert!(stale.data.is_none());

    heartbeat.scheduler = Some(SchedulerStats {
        epoch: second.epoch(),
        high: 0,
        med: 0,
        low: 0,
        next: 0,
        notready: 0,
        buildavg: 0.0,
    });
    redis.redis().set_daemon_heartbeat(&heartbeat).await?;
    let next = diagnostics.scheduler_queues(&arch, &[age]).await?;
    assert_eq!(next.sources[0].state, SourceState::Fresh);
    assert_eq!(next.sources[1].state, SourceState::Stale);
    let queue = next.data.expect("validated successor");
    assert_eq!(queue.epoch, second.epoch());
    assert_eq!(queue.high, 0);
    assert_eq!(queue.oldest_wait_seconds, None);
    drop(second);
    redis.close().await;
    db.close().await;
    Ok(())
}
