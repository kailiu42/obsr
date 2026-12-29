#![cfg(feature = "testing")]

#[path = "build_scc/fixed_inputs.rs"]
mod fixed_inputs;
#[path = "build_scc/frozen.rs"]
mod frozen;
#[path = "build_scc/imports.rs"]
mod imports;
#[path = "build_scc/lease.rs"]
mod lease;
#[path = "build_scc/promotion.rs"]
mod promotion;
#[path = "build_scc/publication.rs"]
mod publication;
#[path = "build_scc/roots.rs"]
mod roots;
#[path = "build_scc/stable_inputs.rs"]
mod stable_inputs;

use std::{error::Error, time::Duration};

use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobSelector, FailureStage, ImportKey, JobLease, NewBuildJob,
    PgBuildJobQueue, PgBuildJobs, PrivateImport,
};
use obsr_db::build::meta::meta_md5;
use obsr_db::build::scc::{
    SccError,
    ledger::{
        self, Completion, CompletionStatus, Component, Dispatch, Dispatched, Guard, RunVersion,
        Start, Started, Stop,
    },
    policy::{get_policy, write_policy},
    views::{self, ViewKind},
};
use obsr_db::build::{BuildError, SchedulerEpoch, Target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::testing::TestDb;
use obsr_model::scc::{
    ArtifactRef, OnLimit, PolicyMode, PolicyOptions, PolicyRevision, RunState, ViewRevision,
    WaveLimit,
};
use obsr_model::types::{BuildOutcome, JobId, Md5, MultibuildName, SrcMd5};
use serde_json::json;
use sqlx::{PgPool, PgTransaction, migrate::Migrator};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Fixture {
    db: TestDb,
    leader: Leadership,
    epoch: SchedulerEpoch,
    target: Target,
    project: i64,
    producers: [i64; 2],
    revision: PolicyRevision,
    source: SrcMd5,
    meta: Md5,
}

const ELECTION: &str = "scheduler:x86_64";
const META: &str = "abc\n";

impl Fixture {
    async fn start(waves: u8, on_limit: OnLimit, mode: PolicyMode) -> TestResult<Self> {
        let db = TestDb::start().await;
        let pool = db.db().pool();
        let (target, project) = seed(pool).await?;
        let mut tx = pool.begin().await?;
        let policy = write_policy(
            &mut tx,
            project,
            PolicyRevision(0),
            PolicyOptions {
                mode: Some(mode),
                max_waves: Some(WaveLimit::try_from(waves)?),
                on_limit: Some(on_limit),
                ..PolicyOptions::default()
            },
            &"scheduler-test".parse()?,
        )
        .await?;
        let mut producers = [0; 2];
        for (producer, name) in producers.iter_mut().zip(["one", "two"]) {
            *producer = sqlx::query_scalar(
                "INSERT INTO packages (project_id, name) VALUES ($1,$2) RETURNING id",
            )
            .bind(project)
            .bind(name)
            .fetch_one(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        let leader = LeaderElector::new(db.db())
            .acquire(ELECTION, "scc-database-test")
            .await?
            .expect("own scheduler election");
        let epoch = SchedulerEpoch {
            arch: target.arch.clone(),
            epoch: leader.epoch(),
        };
        Ok(Self {
            db,
            leader,
            epoch,
            target,
            project,
            producers,
            revision: policy.revision,
            source: "0123456789abcdef0123456789abcdef".parse()?,
            meta: meta_md5(META),
        })
    }

    fn pool(&self) -> &PgPool {
        self.db.db().pool()
    }

    async fn close(self) {
        drop(self.leader);
        self.db.close().await;
    }

    async fn begin(&self) -> TestResult<PgTransaction<'_>> {
        Ok(self.pool().begin().await?)
    }

    async fn runs(&self, event: &str, components: &[Component<'_>]) -> TestResult<Vec<RunVersion>> {
        let mut tx = self.begin().await?;
        let Started::New(_, runs) = ledger::start(
            &mut tx,
            &self.epoch,
            &self.target,
            Start {
                events: &[event],
                policy_revision: self.revision,
                stable: None,
                replaces: &[],
                components,
            },
        )
        .await?
        else {
            panic!("expected a new generation");
        };
        tx.commit().await?;
        Ok(runs)
    }

    fn dispatch<'a>(
        &'a self,
        name: &'a MultibuildName,
        producer: usize,
        actual: &'a ArtifactRef,
        view: Option<ViewRevision>,
    ) -> Dispatch<'a> {
        Dispatch {
            job: NewBuildJob {
                target: &self.target,
                package_name: name,
                job_name: name.as_str(),
                srcmd5: &self.source,
                verifymd5: None,
                rev: None,
                versrel: "1-1",
                recipe_type: None,
                recipe_max_jobs: None,
                bcnt: 1,
                reason: None,
                buildinfo: "<buildinfo/>",
                meta: META,
                meta_md5: &self.meta,
                sign: false,
                dispatch_score: 0.0,
            },
            producer_id: self.producers[producer],
            actual,
            input_view: view,
        }
    }

    async fn candidate(&self, base: Option<ViewRevision>, key: &str) -> TestResult<ViewRevision> {
        let mut conn = self.pool().acquire().await?;
        Ok(views::create_view(
            &mut conn,
            &self.target,
            ViewKind::Candidate,
            base,
            &artifact(key),
        )
        .await?)
    }

    async fn claim_job(&self, job: JobId) -> TestResult<JobLease> {
        let [claim]: [_; 1] = PgBuildJobQueue::new(self.db.db())
            .claim(
                &BuildJobSelector {
                    worker_incarnation: None,
                    host_arch: self.target.arch.clone(),
                    arch: self.target.arch.clone(),
                    session_id: "scc-worker".into(),
                },
                1,
                Duration::from_secs(30),
                "scc-worker",
            )
            .await?
            .try_into()
            .expect("one scheduled job");
        let lease = claim.item.lease;
        assert_eq!(lease.job.id, job);
        Ok(lease)
    }

    async fn finish_job(&self, job: JobId) -> TestResult<JobLease> {
        let lease = self.claim_job(job).await?;
        let mut tx = self.begin().await?;
        assert!(
            ledger::inputs_for_lease(&mut tx, &self.target, lease)
                .await?
                .is_some()
        );
        PgBuildJobs
            .commit_result(&mut tx, lease, &BuildOutcome::Succeeded, &[])
            .await?;
        tx.commit().await?;
        Ok(lease)
    }
}

async fn seed(pool: &PgPool) -> TestResult<(Target, i64)> {
    let (repository_id, project): (i64, i64) = sqlx::query_as(
        "WITH shards AS (
             INSERT INTO storage_shards (kind, name, internal_url, external_url)
             VALUES ('src', 'source', 'https://src.test', 'https://src.test'),
                    ('repo', 'results', 'https://repo.test', 'https://repo.test') RETURNING id, kind
         ), project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             SELECT 'Scc', s.id, r.id FROM shards s, shards r
             WHERE s.kind = 'src' AND r.kind = 'repo' RETURNING id
         )
         INSERT INTO repositories (project_id, name)
         SELECT id, 'standard' FROM project RETURNING id, project_id",
    )
    .fetch_one(pool)
    .await?;
    let target = Target {
        repository_id,
        arch: "x86_64".parse()?,
    };
    sqlx::query("INSERT INTO repository_architectures VALUES ($1, $2, 0)")
        .bind(repository_id)
        .bind(target.arch.as_str())
        .execute(pool)
        .await?;
    Ok((target, project))
}

fn component<'a>(key: &'a str, members: &'a [MultibuildName]) -> Component<'a> {
    Component {
        key,
        graph_hash: key,
        members,
        candidate: None,
    }
}

fn guard(run: RunVersion, stable: Option<ViewRevision>) -> Guard {
    Guard { run, stable }
}

fn artifact(key: &str) -> ArtifactRef {
    ArtifactRef {
        key: key.into(),
        sha256: "ab".repeat(32),
        size_bytes: 42,
    }
}

#[tokio::test]
async fn old_project_and_job_survive_migration_without_acquiring_a_budget() -> TestResult {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    let db = TestDb::empty().await;
    let pool = db.db().pool();
    MIGRATOR.run_to(20261228120100, pool).await?;
    let (target, project) = seed(pool).await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id, job_name,
            srcmd5, versrel, bcnt, buildinfo, epoch)
         SELECT $1, 'x86_64', 'old', repo_shard_id, 'old', repeat('0',32),
            '1-1', 1, '<buildinfo/>', 1 FROM projects WHERE id = $2 RETURNING id",
    )
    .bind(target.repository_id)
    .bind(project)
    .fetch_one(pool)
    .await?;
    MIGRATOR.run(pool).await?;
    let state: String = sqlx::query_scalar("SELECT state FROM build_jobs WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await?;
    assert_eq!(state, "scheduled");
    assert_eq!(
        get_policy(pool, project).await?.effective.mode,
        PolicyMode::Legacy
    );
    let mut conn = pool.acquire().await?;
    assert!(ledger::active_runs(&mut conn, &target).await?.is_empty());
    assert!(
        ledger::actual_inputs(&mut conn, JobId::new(id))
            .await?
            .is_none()
    );
    drop(conn);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn freeze_upgrade_recovers_only_the_latest_effective_membership() -> TestResult {
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    let db = TestDb::empty().await;
    let pool = db.db().pool();
    MIGRATOR.run_to(20261229000600, pool).await?;
    let (target, project) = seed(pool).await?;
    let mut tx = pool.begin().await?;
    let policy = write_policy(
        &mut tx,
        project,
        PolicyRevision(0),
        PolicyOptions {
            mode: Some(PolicyMode::Bounded),
            ..PolicyOptions::default()
        },
        &"scheduler-test".parse()?,
    )
    .await?;
    for (key, policy_revision, state, members) in [
        ("obsolete", 0, "held", &["obsolete"][..]),
        (
            "previous",
            policy.effective_revision.0,
            "held",
            &["retained:debug", "reopened"][..],
        ),
        (
            "old-component",
            policy.effective_revision.0,
            "running",
            &[][..],
        ),
        (
            "current",
            policy.effective_revision.0,
            "running",
            &["reopened"][..],
        ),
        (
            "newer-generation",
            policy.effective_revision.0,
            "stable",
            &["regrouped:debug"][..],
        ),
    ] {
        sqlx::query(
            "WITH generation AS (
                 INSERT INTO scc_generation
                    (repository_id, arch, policy_revision, effective_policy_revision, policy, wave_limit)
                 VALUES ($1,$2,$3,$3,$4,2) RETURNING id
             ), run AS (
                 INSERT INTO scc_run
                     (repository_id, arch, generation, component, graph_hash,
                      wave, state, diagnostic, finished_at)
                 SELECT $1, $2, id, $5, $5, 1, $6, jsonb_build_object('run', $5::text),
                     CASE WHEN $6 <> 'running' THEN now() END
                 FROM generation RETURNING id, generation
             )
             INSERT INTO scc_member (repository_id, arch, generation, run_id, member)
             SELECT $1, $2, generation, id, unnest($7::text[]) FROM run",
        )
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(policy_revision)
        .bind(sqlx::types::Json(&policy.effective))
        .bind(key)
        .bind(state)
        .bind(members)
        .execute(&mut *tx)
        .await?;
    }
    // A later topology install in a still-live older generation can take a
    // member once its newer-generation run has published.
    let (older_generation, held_run): (i64, i64) = sqlx::query_as(
        "WITH predecessor AS (
             UPDATE scc_run SET state = 'superseded', revision = 1, finished_at = now()
             WHERE repository_id = $1 AND arch = $2 AND component = 'old-component'
             RETURNING repository_id, arch, generation
         ), successor AS (
             INSERT INTO scc_run
                 (repository_id, arch, generation, component, graph_hash,
                  wave, state, diagnostic, finished_at)
             SELECT repository_id, arch, generation, 'regrouped', 'changed',
                 2, 'held', '{\"run\":\"regrouped\"}'::jsonb, now()
             FROM predecessor
             RETURNING repository_id, arch, generation, id
         ), assigned AS (
             INSERT INTO scc_member (repository_id, arch, generation, run_id, member)
             SELECT repository_id, arch, generation, id, member FROM successor
             CROSS JOIN (VALUES ('still-present'), ('regrouped:debug')) AS members(member)
         )
         SELECT generation, id FROM successor",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    MIGRATOR.run(pool).await?;
    let mut conn = pool.acquire().await?;
    let frozen = ledger::frozen_members(&mut conn, &target).await?;
    let [regrouped, held, still_present] = frozen.as_slice() else {
        panic!("only the latest effective held memberships should survive: {frozen:?}");
    };
    assert_eq!(held.member.as_str(), "retained:debug");
    assert_eq!(held.state, RunState::Held);
    assert_eq!(held.diagnostic, Some(json!({"run": "previous"})));
    assert_eq!(regrouped.member.as_str(), "regrouped:debug");
    assert_eq!(regrouped.generation.0, older_generation);
    assert_eq!(regrouped.source_run_id, held_run);
    assert_eq!(regrouped.wave, 2);
    assert_eq!(regrouped.state, RunState::Held);
    assert_eq!(regrouped.diagnostic, Some(json!({"run": "regrouped"})));
    assert_eq!(still_present.member.as_str(), "still-present");
    assert_eq!(still_present.source_run_id, held_run);
    drop(conn);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn slot_job_and_inputs_are_atomic_and_epoch_does_not_fence_valid_import() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one:debug".parse()?, "two".parse()?];
    let run = fixture
        .runs("source:1", &[component("ring", &names)])
        .await?[0];
    let request = guard(run, None);
    let mut tx = fixture.begin().await?;
    let mut invalid = artifact("invalid");
    invalid.sha256.clear();
    assert!(matches!(
        ledger::dispatch(
            &mut tx,
            &fixture.epoch,
            request,
            fixture.dispatch(&names[0], 0, &invalid, None)
        )
        .await,
        Err(SccError::InvalidInput)
    ));
    tx.commit().await?;
    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM build_jobs")
        .fetch_one(fixture.pool())
        .await?;
    assert_eq!(jobs, 0);

    let inputs = artifact("exact-inputs");
    let mut tx = fixture.begin().await?;
    let Dispatched::New(job, dispatched) = ledger::dispatch(
        &mut tx,
        &fixture.epoch,
        request,
        fixture.dispatch(&names[0], 0, &inputs, None),
    )
    .await?
    else {
        panic!("new logical job");
    };
    tx.commit().await?;
    let mut tx = fixture.begin().await?;
    assert_eq!(
        ledger::dispatch(
            &mut tx,
            &fixture.epoch,
            guard(dispatched, None),
            fixture.dispatch(&names[0], 0, &inputs, None)
        )
        .await?,
        Dispatched::Existing(job)
    );
    let difference = artifact("suppressed-difference");
    let comparison = ledger::Suppression {
        member: &names[0],
        baseline: job,
        key: "vector-v1",
        differences: &difference,
    };
    ledger::record_suppression(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        guard(dispatched, None),
        comparison,
    )
    .await?;
    assert_eq!(
        ledger::suppressed(
            &mut tx,
            &fixture.target,
            guard(dispatched, None),
            comparison
        )
        .await?,
        Some(difference)
    );
    assert_eq!(ledger::actual_inputs(&mut tx, job).await?, Some(inputs));
    tx.commit().await?;
    let lease = fixture.finish_job(job).await?;

    let successor = SchedulerEpoch {
        arch: fixture.epoch.arch.clone(),
        epoch: sqlx::query_scalar(
            "UPDATE leader_epochs SET epoch = epoch + 1 WHERE name = $1 RETURNING epoch",
        )
        .bind(ELECTION)
        .fetch_one(fixture.pool())
        .await?,
    };
    let candidate = fixture.candidate(None, "first-candidate").await?;
    let mut tx = fixture.begin().await?;
    assert!(matches!(
        ledger::advance(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            guard(dispatched, None)
        )
        .await,
        Err(SccError::Build(BuildError::Fenced))
    ));
    let CompletionStatus::Accepted(settled) = ledger::settle(
        &mut tx,
        &fixture.target,
        Completion::Imported {
            lease,
            expected: guard(dispatched, None),
            candidate: Some(candidate),
        },
    )
    .await?
    else {
        panic!("old scheduler's job remains valid");
    };
    assert_eq!(
        ledger::settle(
            &mut tx,
            &fixture.target,
            Completion::Imported {
                lease,
                expected: guard(dispatched, None),
                candidate: Some(candidate),
            }
        )
        .await?,
        CompletionStatus::Duplicate
    );
    assert_eq!(
        ledger::spent_slots(&mut tx, &fixture.target, run.generation)
            .await?
            .len(),
        1
    );
    assert!(matches!(
        ledger::promote(
            &mut tx,
            &successor,
            &fixture.target,
            guard(settled, None),
            candidate,
            &[],
            None,
        )
        .await,
        Err(SccError::InvalidInput)
    ));
    let advanced =
        ledger::advance(&mut tx, &successor, &fixture.target, guard(settled, None)).await?;
    let Started::Duplicate = ledger::start(
        &mut tx,
        &successor,
        &fixture.target,
        Start {
            events: &["source:1"],
            policy_revision: fixture.revision,
            stable: None,
            replaces: &[advanced],
            components: &[component("ring", &names)],
        },
    )
    .await?
    else {
        panic!("redelivery must not create a generation");
    };
    tx.commit().await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn job_purge_preserves_inputs_until_slots_and_comparisons_are_retired() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one".parse()?, "two".parse()?];
    let ring = [component("ring", &names)];
    let run = fixture.runs("source:old", &ring).await?[0];
    let actual = artifact("original-consumption");
    let mut tx = fixture.begin().await?;
    let Dispatched::New(job, dispatched) = ledger::dispatch(
        &mut tx,
        &fixture.epoch,
        guard(run, None),
        fixture.dispatch(&names[0], 0, &actual, None),
    )
    .await?
    else {
        panic!("new logical job");
    };
    tx.commit().await?;

    let lease = fixture.finish_job(job).await?;
    let candidate = fixture.candidate(None, "old-candidate").await?;
    let mut tx = fixture.begin().await?;
    let shard = PgBuildJobs
        .locate(&mut tx, job)
        .await?
        .expect("finished job")
        .repo_shard_id;
    assert!(
        PgBuildJobs
            .claim_imports(&mut tx, shard, 1)
            .await?
            .is_empty()
    );
    assert!(matches!(
        PgBuildJobs
            .mark_imported_with_files(&mut tx, lease.job, &[])
            .await,
        Err(BuildError::InvalidTransition)
    ));
    assert!(matches!(
        PgBuildJobs
            .mark_failed(&mut tx, lease.job, FailureStage::Import, "legacy")
            .await,
        Err(BuildError::InvalidTransition)
    ));
    let key = ImportKey {
        job: lease.job,
        target: fixture.target.clone(),
        shard,
    };
    let CompletionStatus::Accepted(settled) = PgBuildJobs
        .settle_private_import(
            &mut tx,
            &key,
            lease,
            PrivateImport::Result {
                expected: guard(dispatched, None),
                candidate: Some(candidate),
                files: &[],
            },
        )
        .await?
    else {
        panic!("accepted attempt");
    };
    tx.commit().await?;

    let cutoff = time::OffsetDateTime::now_utc() + time::Duration::minutes(1);
    let mut tx = fixture.begin().await?;
    assert_eq!(PgBuildJobs.purge_terminal(&mut tx, cutoff).await?, 1);
    assert_eq!(
        ledger::collect_actual_inputs(&mut tx, &fixture.target).await?,
        0
    );
    tx.commit().await?;

    // Recover the active run from a fresh transaction with no ordinary job row.
    let mut tx = fixture.begin().await?;
    let slots = ledger::spent_slots(&mut tx, &fixture.target, settled.generation).await?;
    assert_eq!(slots[0].job_id, job.get());
    assert_eq!(slots[0].outcome.as_deref(), Some("succeeded"));
    assert_eq!(
        ledger::actual_inputs(&mut tx, job).await?.as_ref(),
        Some(&actual)
    );
    let Started::New(_, next) = ledger::start(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        Start {
            events: &["source:new"],
            policy_revision: fixture.revision,
            stable: None,
            replaces: &[settled],
            components: &ring,
        },
    )
    .await?
    else {
        panic!("new external generation");
    };
    let next = guard(next[0], None);
    let differences = artifact("suppressed-against-retired-job");
    let comparison = ledger::Suppression {
        member: &names[0],
        baseline: job,
        key: "recomputed-vector",
        differences: &differences,
    };
    ledger::record_suppression(&mut tx, &fixture.epoch, &fixture.target, next, comparison).await?;
    assert_eq!(
        ledger::retire_terminal(&mut tx, &fixture.target, cutoff).await?,
        1
    );
    assert!(
        ledger::spent_slots(&mut tx, &fixture.target, settled.generation)
            .await?
            .is_empty()
    );
    assert_eq!(
        ledger::collect_actual_inputs(&mut tx, &fixture.target).await?,
        0
    );
    assert_eq!(
        ledger::suppressed(&mut tx, &fixture.target, next, comparison)
            .await?
            .as_ref(),
        Some(&differences)
    );
    assert_eq!(
        ledger::actual_inputs(&mut tx, job).await?.as_ref(),
        Some(&actual)
    );

    ledger::stop(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        next,
        Stop::GraphChanged,
        &json!({}),
    )
    .await?;
    assert_eq!(
        ledger::retire_terminal(&mut tx, &fixture.target, cutoff).await?,
        1
    );
    assert_eq!(
        ledger::collect_actual_inputs(&mut tx, &fixture.target).await?,
        1
    );
    assert_eq!(ledger::actual_inputs(&mut tx, job).await?, None);
    tx.commit().await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn exhaustion_keeps_only_held_candidate_and_never_publishes() -> TestResult {
    for (action, state) in [
        (OnLimit::Held, RunState::Held),
        (OnLimit::Discard, RunState::Discarded),
    ] {
        let waves = 1;
        let fixture = Fixture::start(waves, action, PolicyMode::Bounded).await?;
        let names = ["one".parse()?, "two".parse()?];
        let run = fixture
            .runs("source:2", &[component("ring", &names)])
            .await?[0];
        let candidate = fixture.candidate(None, "private").await?;
        let mut tx = fixture.begin().await?;
        let [run]: [_; 1] = ledger::reconcile(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            None,
            &[run],
            &[Component {
                candidate: Some(candidate),
                ..component("ring", &names)
            }],
        )
        .await?
        .try_into()
        .expect("replacement run");
        assert_eq!(
            ledger::stop(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                guard(run, None),
                Stop::Limit,
                &json!({"path": "one -> two"})
            )
            .await?,
            state
        );
        assert!(matches!(
            ledger::advance(&mut tx, &fixture.epoch, &fixture.target, guard(run, None)).await,
            Err(SccError::Stale)
        ));
        assert!(
            views::pin_stable(&mut tx, &fixture.target, views::PinKind::Reader)
                .await?
                .is_none()
        );
        let stopped = ledger::read_run(&mut tx, &fixture.target, run.id)
            .await?
            .expect("terminal run");
        assert_eq!(
            stopped.candidate_view,
            (action == OnLimit::Held).then_some(candidate)
        );
        assert_eq!(stopped.wave, i16::from(waves));
        tx.commit().await?;
        let event_kinds: Vec<String> = sqlx::query_scalar(
            "SELECT kind FROM events WHERE kind IN ('scc.run.stopped', 'repo.finished')",
        )
        .fetch_all(fixture.pool())
        .await?;
        assert_eq!(event_kinds, ["scc.run.stopped"]);
        assert_eq!(
            views::collect_view(fixture.pool(), &fixture.target, candidate).await?,
            action == OnLimit::Discard
        );
        let mut tx = fixture.begin().await?;
        assert_eq!(
            ledger::retire_terminal(
                &mut tx,
                &fixture.target,
                time::OffsetDateTime::now_utc() + time::Duration::minutes(1)
            )
            .await?,
            2
        );
        tx.commit().await?;
        if action == OnLimit::Held {
            assert!(views::collect_view(fixture.pool(), &fixture.target, candidate).await?);
        }
        fixture.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn split_reuses_slots_and_superseded_result_is_only_audited() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one".parse()?, "two".parse()?];
    let original = fixture
        .runs("source:4", &[component("ring", &names)])
        .await?[0];
    let snapshot = artifact("job-input");
    let mut tx = fixture.begin().await?;
    let Dispatched::New(job, dispatched) = ledger::dispatch(
        &mut tx,
        &fixture.epoch,
        guard(original, None),
        fixture.dispatch(&names[0], 0, &snapshot, None),
    )
    .await?
    else {
        panic!("new job");
    };
    let split = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        None,
        &[dispatched],
        &[
            component("left", &names[..1]),
            component("right", &names[1..]),
        ],
    )
    .await?;
    assert_eq!(
        ledger::dispatch(
            &mut tx,
            &fixture.epoch,
            guard(split[0], None),
            fixture.dispatch(&names[0], 0, &snapshot, None)
        )
        .await?,
        Dispatched::Existing(job)
    );
    let merged = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        None,
        &split,
        &[component("ring", &names)],
    )
    .await?[0];
    assert_eq!(merged.generation, original.generation);
    assert_eq!(
        ledger::spent_slots(&mut tx, &fixture.target, original.generation)
            .await?
            .len(),
        1
    );
    tx.commit().await?;
    let lease = fixture.finish_job(job).await?;
    let mut tx = fixture.begin().await?;
    assert!(
        matches!(ledger::start(&mut tx, &fixture.epoch, &fixture.target, Start {
        events: &["source:5"], policy_revision: fixture.revision, stable: None,
        replaces: &[merged], components: &[component("ring", &names)],
    }).await?, Started::New(generation, _) if generation > original.generation)
    );
    let completion = Completion::Imported {
        lease,
        expected: guard(merged, None),
        candidate: None,
    };
    assert_eq!(
        ledger::settle(&mut tx, &fixture.target, completion).await?,
        CompletionStatus::Stale
    );
    assert_eq!(
        ledger::settle(&mut tx, &fixture.target, completion).await?,
        CompletionStatus::Stale
    );
    assert_eq!(
        ledger::spent_slots(&mut tx, &fixture.target, original.generation).await?[0].outcome,
        None
    );
    tx.commit().await?;
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM scc_late_completion WHERE job_id = $1")
            .bind(job.get())
            .fetch_one(fixture.pool())
            .await?;
    assert_eq!(audited, 1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn competing_promotions_require_fresh_merged_manifest() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one".parse()?, "two".parse()?];
    let mut runs = fixture
        .runs(
            "source:6",
            &[
                component("left", &names[..1]),
                component("right", &names[1..]),
            ],
        )
        .await?;
    let left = fixture.candidate(None, "manifests/one").await?;
    let right = fixture.candidate(None, "manifests/two").await?;
    let mut tx = fixture.begin().await?;
    for (index, (key, candidate)) in [("left", left), ("right", right)].into_iter().enumerate() {
        runs[index] = ledger::reconcile(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            None,
            &runs[index..=index],
            &[Component {
                candidate: Some(candidate),
                ..component(key, &names[index..=index])
            }],
        )
        .await?[0];
    }
    tx.commit().await?;
    let publish = async |index: usize, revision| -> TestResult<Result<(), SccError>> {
        let mut tx = fixture.begin().await?;
        let outcome = ledger::promote(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            guard(runs[index], None),
            revision,
            &[],
            None,
        )
        .await;
        tx.commit().await?;
        Ok(outcome)
    };
    let (a, b) = tokio::join!(publish(0, left), publish(1, right));
    let (current, stale, index) = match (a?, b?) {
        (Ok(()), Err(SccError::Conflict)) => (left, right, 1),
        (Err(SccError::Conflict), Ok(())) => (right, left, 0),
        outcome => panic!("expected one promotion: {outcome:?}"),
    };
    let other = runs[index];
    let merged = fixture
        .candidate(Some(current), "manifests/one+two")
        .await?;
    let mut tx = fixture.begin().await?;
    assert!(
        ledger::promote(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            guard(other, Some(current)),
            stale,
            &[],
            None
        )
        .await
        .is_err()
    );
    let [rebased]: [_; 1] = ledger::reconcile(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        Some(current),
        &[other],
        &[Component {
            candidate: Some(merged),
            ..component(["left", "right"][index], &names[index..=index])
        }],
    )
    .await?
    .try_into()
    .expect("one reconciled component");
    ledger::promote(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        guard(rebased, Some(current)),
        merged,
        &[],
        None,
    )
    .await?;
    let pinned = views::pin_stable(&mut tx, &fixture.target, views::PinKind::Reader)
        .await?
        .expect("stable view");
    assert_eq!(pinned.revision, merged);
    let view = views::read_view(&mut tx, &fixture.target, merged)
        .await?
        .expect("merged manifest");
    assert_eq!(view.key, "manifests/one+two");
    tx.commit().await?;
    assert_eq!(
        get_policy(fixture.pool(), fixture.project).await?.revision,
        fixture.revision
    );
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn observe_does_not_charge_dispatch_or_publish() -> TestResult {
    let fixture = Fixture::start(16, OnLimit::Held, PolicyMode::Observe).await?;
    let names = ["one".parse()?, "two".parse()?];
    let run = fixture
        .runs("source:7", &[component("ring", &names)])
        .await?[0];
    let mut tx = fixture.begin().await?;
    assert!(matches!(
        ledger::dispatch(
            &mut tx,
            &fixture.epoch,
            guard(run, None),
            fixture.dispatch(&names[0], 0, &artifact("observe"), None)
        )
        .await,
        Err(SccError::InvalidInput)
    ));
    ledger::finish_observation(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        guard(run, None),
        &json!({"would_dispatch": 2}),
    )
    .await?;
    assert!(
        ledger::spent_slots(&mut tx, &fixture.target, run.generation)
            .await?
            .is_empty()
    );
    assert!(
        views::pin_stable(&mut tx, &fixture.target, views::PinKind::Reader)
            .await?
            .is_none()
    );
    tx.commit().await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn explicit_default_does_not_fence_but_policy_aba_does() -> TestResult {
    let fixture = Fixture::start(2, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["one".parse()?, "two".parse()?];
    let run = fixture
        .runs("source:policy", &[component("ring", &names)])
        .await?[0];
    let actor = "scheduler-test".parse()?;
    let current = get_policy(fixture.pool(), fixture.project).await?;
    let options = PolicyOptions {
        on_limit: None,
        ..current.explicit
    };
    let mut tx = fixture.begin().await?;
    let explicit_change = write_policy(
        &mut tx,
        fixture.project,
        current.revision,
        options.clone(),
        &actor,
    )
    .await?;
    tx.commit().await?;
    assert_ne!(explicit_change.revision, current.revision);
    assert_eq!(
        explicit_change.effective_revision,
        current.effective_revision
    );

    let mut tx = fixture.begin().await?;
    let snapshot = artifact("same-effective-policy");
    assert_eq!(
        ledger::invalidate_policy(&mut tx, &fixture.epoch, &fixture.target).await?,
        0
    );
    assert!(matches!(
        ledger::dispatch(
            &mut tx,
            &fixture.epoch,
            guard(run, None),
            fixture.dispatch(&names[0], 0, &snapshot, None)
        )
        .await?,
        Dispatched::New(..)
    ));
    tx.rollback().await?;

    let mut tx = fixture.begin().await?;
    let changed = write_policy(
        &mut tx,
        fixture.project,
        explicit_change.revision,
        PolicyOptions {
            mode: Some(PolicyMode::Observe),
            ..options.clone()
        },
        &actor,
    )
    .await?;
    let restored =
        write_policy(&mut tx, fixture.project, changed.revision, options, &actor).await?;
    tx.commit().await?;
    assert_eq!(restored.effective, current.effective);
    assert!(restored.effective_revision > current.effective_revision);

    let mut tx = fixture.begin().await?;
    assert!(matches!(
        ledger::dispatch(
            &mut tx,
            &fixture.epoch,
            guard(run, None),
            fixture.dispatch(&names[0], 0, &snapshot, None)
        )
        .await,
        Err(SccError::Stale)
    ));
    assert_eq!(
        ledger::invalidate_policy(&mut tx, &fixture.epoch, &fixture.target).await?,
        1
    );
    assert_eq!(
        ledger::invalidate_policy(&mut tx, &fixture.epoch, &fixture.target).await?,
        0
    );
    tx.commit().await?;
    fixture.close().await;
    Ok(())
}

#[test]
fn topology_and_event_replays_match_the_logical_slot_set() -> TestResult {
    use proptest::prelude::*;
    use proptest::test_runner::{RngSeed, TestCaseError, TestRunner};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let fixture = runtime.block_on(Fixture::start(1, OnLimit::Held, PolicyMode::Bounded))?;
    let names = ["one:debug".parse()?, "two".parse()?];
    let ring = [component("ring", &names)];
    let split = [
        component("left", &names[..1]),
        component("right", &names[1..]),
    ];
    let snapshot = artifact("property-input");
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 12,
        rng_seed: RngSeed::Fixed(694),
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let result = runner.run(
        &proptest::collection::vec((0usize..2, any::<bool>()), 1..16),
        |sequence| {
            runtime
                .block_on(async {
                    let mut tx = fixture.begin().await?;
                    let start = Start {
                        events: &["property:source"],
                        policy_revision: fixture.revision,
                        stable: None,
                        replaces: &[],
                        components: &ring,
                    };
                    let Started::New(generation, mut runs) =
                        ledger::start(&mut tx, &fixture.epoch, &fixture.target, start).await?
                    else {
                        return Err("fresh generation expected".into());
                    };
                    let mut model = [None; 2];
                    for (member, separated) in sequence {
                        if separated != (runs.len() == 2) {
                            runs = ledger::reconcile(
                                &mut tx,
                                &fixture.epoch,
                                &fixture.target,
                                None,
                                &runs,
                                if separated { &split } else { &ring },
                            )
                            .await?;
                        }
                        let owner = if separated { member } else { 0 };
                        let decision = ledger::dispatch(
                            &mut tx,
                            &fixture.epoch,
                            guard(runs[owner], None),
                            fixture.dispatch(&names[member], member, &snapshot, None),
                        )
                        .await?;
                        match (model[member], decision) {
                            (None, Dispatched::New(job, version)) => {
                                model[member] = Some(job);
                                runs[owner] = version;
                            }
                            (Some(expected), Dispatched::Existing(actual))
                                if expected == actual => {}
                            _ => {
                                return Err("logical job identity changed on replay".into());
                            }
                        }
                        if ledger::start(&mut tx, &fixture.epoch, &fixture.target, start).await?
                            != Started::Duplicate
                        {
                            return Err("external event reset the budget on replay".into());
                        }
                    }
                    let actual: Vec<_> = ledger::spent_slots(&mut tx, &fixture.target, generation)
                        .await?
                        .into_iter()
                        .map(|slot| (slot.wave, slot.job_id))
                        .collect();
                    let expected: Vec<_> = model
                        .into_iter()
                        .flatten()
                        .map(|job| (1, job.get()))
                        .collect();
                    tx.rollback().await?;
                    if actual != expected {
                        return Err(format!("{actual:?} != {expected:?}").into());
                    }
                    Ok::<_, Box<dyn Error>>(())
                })
                .map_err(|error| TestCaseError::fail(error.to_string()))
        },
    );
    runtime.block_on(fixture.close());
    result.expect("persisted logical slots match the replay model");
    Ok(())
}
