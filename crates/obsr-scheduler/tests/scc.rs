#[expect(
    dead_code,
    reason = "the other scheduler scenarios use additional fixture helpers"
)]
mod common;
#[path = "scc/progress.rs"]
mod progress;

use std::{collections::VecDeque, sync::Mutex, time::Duration};

use anyhow::{Context, Result};
use common::{ARCH, Fixture, REPO};
use obsr_db::{
    build::{
        BuildError, SchedulerEpoch,
        jobs::{BuildJobRepository, ImportKey, PgBuildJobs, PrivateImport},
        prpa_state::{PgPrpaState, PrpaStateRepository},
        scc::{
            ledger::{self, CompletionStatus, Guard, Run},
            policy::write_policy,
            roots,
            views::{self, ViewKind},
        },
        scheduling::list_target_jobs,
    },
    leader::LeaderElector,
    testing::terminate_advisory_lock_holder,
};
use obsr_model::{
    scc::{
        ArtifactRef, Equivalence, OnLimit, PolicyMode, PolicyOptions, PolicyRevision, RunState,
        ViewRevision, WaveLimit,
    },
    types::{BuildOutcome, JobId, MultibuildName, PackageCode},
};
use obsr_scheduler::checker::Checked;
use obsr_storage_client::{
    ShardId, routes,
    scc::{
        InputSelection, PrepareRequest, PrepareResponse, SCC_SCHEDULER_VERSION,
        SCC_SCHEDULER_VERSION_HEADER, Snapshot,
    },
};
use serde_json::json;
use wiremock::{
    Mock, Request, ResponseTemplate,
    matchers::{body_json, method, path},
};

const BOUNDED: &str = "Bounded";
const PEER: &str = "Peer";
const LEGACY: &str = "Legacy";
const MEMBERS: [&str; 2] = ["a", "b"];
const RING: &str = r#"
projects:
  Bounded: &ring
    config: "Type: spec"
    block: never
    rebuild: local
    packages:
      a:
        files: { a.spec: "Name: a\nVersion: 1\nRelease: 1\nBuildRequires: b-lib\n" }
      b:
        files: { b.spec: "Name: b\nVersion: 1\nRelease: 1\nBuildRequires: a-lib\n" }
    binaries:
      a-lib: { source: a }
      b-lib: { source: b }
  Peer: *ring
  Legacy: *ring
"#;

fn artifact(kind: &str) -> ArtifactRef {
    let sha256 = "ab".repeat(32);
    ArtifactRef {
        key: format!("scc/{kind}/{sha256}"),
        sha256,
        size_bytes: 2,
    }
}

async fn fixture(limit: u8, on_limit: OnLimit) -> Result<Fixture> {
    fixture_for(RING, limit, on_limit).await
}

async fn fixture_for(graph: &str, limit: u8, on_limit: OnLimit) -> Result<Fixture> {
    let f = Fixture::start_inline(graph).await?;
    let mut tx = f.pool().begin().await?;
    for project in [BOUNDED, PEER] {
        write_policy(
            &mut tx,
            f.target(project).project_id,
            PolicyRevision(0),
            PolicyOptions {
                mode: Some(PolicyMode::Bounded),
                max_waves: Some(WaveLimit::try_from(limit)?),
                on_limit: Some(on_limit),
                ..PolicyOptions::default()
            },
            &"scheduler-test".parse()?,
        )
        .await?;
    }
    tx.commit().await?;
    Mock::given(method("GET"))
        .and(path(routes::SCC_READINESS_PATH))
        .respond_with(
            ResponseTemplate::new(204)
                .insert_header(SCC_SCHEDULER_VERSION_HEADER, SCC_SCHEDULER_VERSION),
        )
        .mount(&f.server)
        .await;
    Mock::given(method("POST"))
        .and(path(routes::SCC_RELEASE_PREPARE_PATH))
        .respond_with(ResponseTemplate::new(204))
        .mount(&f.server)
        .await;
    Ok(f)
}

async fn active(f: &Fixture, project: &str) -> Result<Run> {
    let mut conn = f.pool().acquire().await?;
    let [run] = ledger::active_runs(&mut conn, &f.target(project).target)
        .await?
        .try_into()
        .expect("one active cyclic component");
    Ok(run)
}

async fn check(f: &mut Fixture, project: &str, run: Option<&Run>, jobs: usize) -> Result<Checked> {
    let shard = ShardId(f.target(project).repo_shard_id);
    let has_seed = !f.target(project).paths.is_empty();
    let prpa = format!("{project}/{REPO}/{ARCH}");
    let epoch = json!({"arch": f.epoch.arch, "epoch": f.epoch.epoch});
    let snapshot = |candidate| Snapshot {
        shard,
        stable: None,
        candidate,
        changed: Default::default(),
        packages: Default::default(),
        last: Default::default(),
    };
    let stable = Mock::given(method("POST"))
        .and(path(routes::SCC_SNAPSHOT_PATH))
        .and(body_json(
            json!({"prpa": prpa, "epoch": epoch, "operation": null}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot(None)))
        .mount_as_scoped(&f.server)
        .await;
    // No replacement binaries and no certified success metadata: the private
    // solve keeps selecting the seeded public binaries and remains runnable.
    let candidate = if let Some(run) = run {
        let version = run.version;
        Some(
            Mock::given(method("POST"))
                .and(path(routes::SCC_SNAPSHOT_PATH))
                .and(body_json(json!({
                    "prpa": prpa, "epoch": epoch, "operation": {
                        "id": version.id, "generation": version.generation, "revision": version.revision
                    }
                })))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(snapshot(run.candidate_view)),
                )
                .mount_as_scoped(&f.server)
                .await,
        )
    } else {
        None
    };
    let reference = artifact("inputs");
    let mut pins = Vec::with_capacity(jobs);
    let mut preparations = VecDeque::with_capacity(jobs);
    for _ in 0..jobs {
        let pin = roots::begin_prepare(f.pool(), &reference).await?;
        pins.push(pin);
        let mut body = serde_json::to_string(&PrepareResponse {
            reference: reference.clone(),
            pin_id: pin.0,
        })?;
        body.push('\n');
        preparations.push_back(body);
    }
    let prepare = if jobs == 0 {
        None
    } else {
        let preparations = Mutex::new(preparations);
        Some(
            Mock::given(method("POST"))
                .and(path(routes::SCC_PREPARE_PATH))
                .and(move |req: &Request| {
                    let Ok(request) =
                        serde_json::from_slice::<PrepareRequest<Vec<InputSelection>>>(&req.body)
                    else {
                        return false;
                    };
                    let mut local = 0;
                    let mut seeds = 0;
                    for selection in request.selections {
                        match selection {
                            InputSelection::Legacy(input)
                                if input.prpa == request.prpa
                                    && matches!(input.name.as_str(), "a-lib" | "b-lib") =>
                            {
                                local += 1
                            }
                            InputSelection::Legacy(input)
                                if input.prpa.project().as_str() == "Inputs"
                                    && input.name == "seed-lib" =>
                            {
                                seeds += 1
                            }
                            _ => return false,
                        }
                    }
                    request.prpa.to_string() == prpa && local == 1 && seeds == usize::from(has_seed)
                })
                .respond_with(move |_: &Request| {
                    let body = preparations
                        .lock()
                        .expect("prepare response queue")
                        .pop_front()
                        .expect("unexpected extra preparation");
                    ResponseTemplate::new(200).set_body_string(body)
                })
                .expect(u64::try_from(jobs)?)
                .mount_as_scoped(&f.server)
                .await,
        )
    };
    let checked = f.check(project).await?;
    assert_eq!(checked.created, jobs);
    assert!(checked.stale.is_empty());
    drop((prepare, candidate, stable));
    if !pins.is_empty() {
        let mut tx = f.pool().begin().await?;
        for pin in pins {
            assert!(!roots::release_prepare(&mut tx, pin).await?);
        }
        tx.rollback().await?;
    }
    Ok(checked)
}

async fn finish(
    f: &Fixture,
    run: &Run,
    member: &str,
    outcome: BuildOutcome,
    candidate: Option<ViewRevision>,
) -> Result<()> {
    let lease = f.claim(BOUNDED, member).await?;
    let repository = f.target(BOUNDED);
    let key = ImportKey {
        job: lease.job,
        target: repository.target.clone(),
        shard: repository.repo_shard_id,
    };
    let mut tx = f.pool().begin().await?;
    let inputs = ledger::inputs_for_lease(&mut tx, &key.target, lease)
        .await?
        .context("bounded dispatch must persist exact inputs")?;
    assert_eq!(inputs.actual, artifact("inputs"));
    if let Some((revision, pin)) = inputs.input_view {
        assert_eq!(Some(revision), run.candidate_view);
        assert!(views::release_pin(&mut tx, pin).await?);
    }
    PgBuildJobs
        .commit_result(&mut tx, lease, &outcome, &[])
        .await?;
    let result = PrivateImport::Result {
        expected: Guard {
            run: run.version,
            stable: None,
        },
        candidate,
        files: &[],
    };
    assert!(matches!(
        PgBuildJobs
            .settle_private_import(&mut tx, &key, lease, result)
            .await?,
        CompletionStatus::Accepted(_)
    ));
    assert_eq!(
        PgBuildJobs
            .settle_private_import(&mut tx, &key, lease, result)
            .await?,
        CompletionStatus::Duplicate
    );
    tx.commit().await?;
    Ok(())
}

async fn run_limit(limit: u8, action: OnLimit, terminal: RunState) -> Result<()> {
    let mut f = fixture(limit, action).await?;
    let target = f.target(BOUNDED).target.clone();
    check(&mut f, BOUNDED, None, 0).await?;
    let mut run = active(&f, BOUNDED).await?;
    let initial = run.version;
    assert_eq!(f.job_count(BOUNDED).await?, 0);
    assert_eq!(f.job_count(LEGACY).await?, 0);

    // Same cyclic recipes, different project policy: ordinary jobs do not
    // debit any wave or acquire a private manifest.
    assert_eq!(f.check(LEGACY).await?.created, MEMBERS.len());
    let legacy = f.claim(LEGACY, MEMBERS[0]).await?;
    let mut tx = f.pool().begin().await?;
    let legacy_target = &f.target(LEGACY).target;
    assert!(
        ledger::active_runs(&mut tx, legacy_target)
            .await?
            .is_empty()
    );
    assert!(
        ledger::inputs_for_lease(&mut tx, legacy_target, legacy)
            .await?
            .is_none()
    );
    tx.commit().await?;

    check(&mut f, PEER, None, 0).await?;
    let peer = active(&f, PEER).await?;
    check(&mut f, PEER, Some(&peer), MEMBERS.len()).await?;
    let peer = active(&f, PEER).await?;

    let mut conn = f.pool().acquire().await?;
    let candidate = views::create_view(
        &mut conn,
        &target,
        ViewKind::Candidate,
        None,
        &artifact("views"),
    )
    .await?;
    drop(conn);
    for wave in 1..=i16::from(limit) {
        assert_eq!(run.wave, wave);
        check(&mut f, BOUNDED, Some(&run), MEMBERS.len()).await?;
        run = active(&f, BOUNDED).await?;
        if wave == 1 {
            f.restart_checker();
            check(&mut f, BOUNDED, Some(&run), 0).await?;
            assert_eq!(active(&f, BOUNDED).await?.version, run.version);
        }
        for member in MEMBERS {
            let replacement = (wave == 1 && member == MEMBERS[0]).then_some(candidate);
            finish(&f, &run, member, BuildOutcome::Unchanged, replacement).await?;
            run = active(&f, BOUNDED).await?;
        }
        check(&mut f, BOUNDED, Some(&run), 0).await?;
        if wave < i16::from(limit) {
            run = active(&f, BOUNDED).await?;
        }
    }

    let mut tx = f.pool().begin().await?;
    let stopped = ledger::read_run(&mut tx, &target, initial.id)
        .await?
        .context("terminal generation")?;
    assert_eq!(stopped.state, terminal);
    assert_eq!(stopped.wave, i16::from(limit));
    assert_eq!(
        stopped.candidate_view,
        (terminal == RunState::Held).then_some(candidate)
    );
    assert!(
        views::pin_stable(&mut tx, &target, views::PinKind::Reader)
            .await?
            .is_none()
    );
    let slots = ledger::spent_slots(&mut tx, &target, initial.generation).await?;
    let expected: Vec<_> = MEMBERS
        .into_iter()
        .flat_map(|member| {
            (1..=i16::from(limit)).map(move |wave| (member, wave, Some("succeeded")))
        })
        .collect();
    assert_eq!(
        slots
            .iter()
            .map(|slot| (slot.member.as_str(), slot.wave, slot.outcome.as_deref()))
            .collect::<Vec<_>>(),
        expected
    );
    for slot in &slots {
        assert_eq!(
            ledger::actual_inputs(&mut tx, JobId::new(slot.job_id)).await?,
            Some(artifact("inputs"))
        );
    }
    tx.commit().await?;
    assert_eq!(f.events("scc.slot.settled").await?.len(), slots.len());
    assert_eq!(f.events("scc.run.stopped").await?.len(), 1);
    assert!(f.events("repo.finished").await?.is_empty());
    assert_eq!(active(&f, PEER).await?.version, peer.version);
    assert_eq!(f.job_count(PEER).await?, 2);
    assert_eq!(f.job_count(LEGACY).await?, 2);

    f.restart_checker();
    let frozen = check(&mut f, BOUNDED, None, 0).await?;
    for member in MEMBERS {
        let member = member.parse::<MultibuildName>()?;
        assert_eq!(
            frozen.state.packstatus.packages[&member].code,
            PackageCode::Blocked
        );
    }
    assert_eq!(f.job_count(BOUNDED).await?, i64::try_from(slots.len())?);
    assert_eq!(f.events("scc.run.stopped").await?.len(), 1);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn checker_holds_at_one_wave() -> Result<()> {
    run_limit(1, OnLimit::Held, RunState::Held).await
}

#[tokio::test]
async fn checker_discards_at_two_waves() -> Result<()> {
    run_limit(2, OnLimit::Discard, RunState::Discarded).await
}

#[tokio::test]
async fn checker_never_schedules_a_seventeenth_wave() -> Result<()> {
    run_limit(16, OnLimit::Held, RunState::Held).await
}

#[tokio::test]
async fn external_cause_survives_wait_for_unchanged_upstream_binaries() -> Result<()> {
    let graph = RING
        .replace("block: never", "block: all\n    paths: [Inputs]")
        .replace(r#"b-lib\n"#, r#"b-lib seed-lib\n"#)
        .replace(r#"a-lib\n"#, r#"a-lib seed-lib\n"#)
        + r#"
  Inputs:
    config: "Type: spec"
    packages:
      seed:
        files: { seed.spec: "Name: seed\nVersion: 1\nRelease: 1\n" }
    binaries:
      seed-lib: { source: seed }
"#;
    let mut f = fixture_for(&graph, 2, OnLimit::Held).await?;
    let upstream = f.target("Inputs").target.repository_id;
    assert_eq!(f.check("Inputs").await?.created, 1);
    let target = f.target(BOUNDED).target.clone();
    let blocked = check(&mut f, BOUNDED, None, 0).await?;
    assert!(
        blocked
            .state
            .packstatus
            .packages
            .values()
            .all(|status| status.code == PackageCode::Blocked)
    );
    {
        let mut conn = f.pool().acquire().await?;
        assert!(ledger::active_runs(&mut conn, &target).await?.is_empty());
    }
    // The upstream scheduler only clears its readiness barrier; its binary
    // catalogue and the consumer's source and policy snapshots do not change.
    f.states
        .get_mut(&upstream)
        .context("upstream scheduler state")?
        .lastcheck
        .as_mut()
        .context("upstream checkpoint")?["notready"] = json!([]);
    f.restart_checker();
    let ready = f.check(LEGACY).await?.created;
    assert_eq!(ready, 1, "block=all allows only the first cycle member");
    check(&mut f, BOUNDED, None, 0).await?;
    let first = active(&f, BOUNDED).await?;
    check(&mut f, BOUNDED, Some(&first), ready).await?;
    let dispatched = active(&f, BOUNDED).await?;
    check(&mut f, BOUNDED, Some(&dispatched), 0).await?;
    assert_eq!(active(&f, BOUNDED).await?.version, dispatched.version);
    let mut conn = f.pool().acquire().await?;
    let slots = ledger::spent_slots(&mut conn, &target, first.version.generation).await?;
    assert_eq!(slots.len(), ready);
    assert!(slots.iter().all(|slot| slot.wave == 1));
    drop(conn);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn observe_keeps_legacy_queue_and_interface_policy_cannot_dispatch() -> Result<()> {
    let mut f = fixture(2, OnLimit::Held).await?;
    let mut tx = f.pool().begin().await?;
    for (project, mode, equivalence) in [
        (PEER, PolicyMode::Observe, Equivalence::Meta),
        (BOUNDED, PolicyMode::Bounded, Equivalence::RpmInterfaceV1),
    ] {
        write_policy(
            &mut tx,
            f.target(project).project_id,
            PolicyRevision(1),
            PolicyOptions {
                mode: Some(mode),
                equivalence: Some(equivalence),
                ..PolicyOptions::default()
            },
            &"scheduler-test".parse()?,
        )
        .await?;
    }
    tx.commit().await?;
    let legacy = f.check(LEGACY).await?;
    let observe = f.check(PEER).await?;
    assert_eq!(legacy.created, MEMBERS.len());
    assert_eq!(observe.created, legacy.created);
    assert_eq!(observe.state.packstatus, legacy.state.packstatus);
    for project in [LEGACY, PEER] {
        let mut conn = f.pool().acquire().await?;
        let target = &f.target(project).target;
        assert!(ledger::active_runs(&mut conn, target).await?.is_empty());
        for job in list_target_jobs(&mut conn, target).await? {
            let inputs = PgBuildJobs
                .dispatch_inputs(&mut conn, job.job.id)
                .await?
                .context("queued job")?;
            let info: obsr_model::xml::BuildInfo = obsr_model::xml::from_str(&inputs.buildinfo)?;
            assert_eq!(info.reason.as_deref(), Some("new build"));
            assert!(
                ledger::actual_inputs(&mut conn, job.job.id)
                    .await?
                    .is_none()
            );
        }
    }
    let rejected = f.check(BOUNDED).await?;
    assert_eq!(rejected.created, 0);
    for member in MEMBERS {
        let member: MultibuildName = member.parse()?;
        let status = &rejected.state.packstatus.packages[&member];
        assert_eq!(status.code, PackageCode::Blocked);
        assert!(
            status
                .details
                .as_deref()
                .is_some_and(|details| details.contains("unavailable RPM interface evidence"))
        );
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn checker_fences_old_leader_and_reopens_failed_cycle_only_for_new_operation() -> Result<()> {
    let mut f = fixture(1, OnLimit::Held).await?;
    let target = f.target(BOUNDED).target.clone();
    check(&mut f, BOUNDED, None, 0).await?;
    let initial = active(&f, BOUNDED).await?;
    check(&mut f, BOUNDED, Some(&initial), MEMBERS.len()).await?;
    let run = active(&f, BOUNDED).await?;
    finish(&f, &run, MEMBERS[0], BuildOutcome::Failed, None).await?;
    let run = active(&f, BOUNDED).await?;

    let election = SchedulerEpoch::election_name(&f.epoch.arch);
    assert!(
        terminate_advisory_lock_holder(&f.db, "leader", &election)
            .await?
            .is_some()
    );
    let successor = LeaderElector::new(f.db.db())
        .acquire(&election, "scc-successor")
        .await?
        .context("acquire after SCC scheduler failover")?;
    tokio::time::timeout(Duration::from_secs(5), f.leader.lost()).await?;
    let error = check(&mut f, BOUNDED, Some(&run), 0)
        .await
        .err()
        .context("the old leader must be fenced")?;
    assert!(
        matches!(error.downcast_ref::<BuildError>(), Some(BuildError::Fenced)),
        "{error:#}"
    );
    assert_eq!(f.job_count(BOUNDED).await?, 2);
    assert_eq!(active(&f, BOUNDED).await?.version, run.version);

    f.epoch.epoch = successor.epoch();
    f.leader = successor;
    f.restart_checker();
    check(&mut f, BOUNDED, Some(&run), 0).await?;
    let mut conn = f.pool().acquire().await?;
    let failed = ledger::read_run(&mut conn, &target, initial.version.id)
        .await?
        .context("failed generation")?;
    assert_eq!(failed.state, RunState::Failed);
    assert_eq!(failed.wave, 1);
    drop(conn);
    let frozen = check(&mut f, BOUNDED, None, 0).await?;
    let member = MEMBERS[0].parse::<MultibuildName>()?;
    assert_eq!(
        frozen.state.packstatus.packages[&member].code,
        PackageCode::Failed
    );
    assert_eq!(f.job_count(BOUNDED).await?, 2);
    assert!(f.events("scc.run.stopped").await?.is_empty());

    // Seed the durable operator checkpoint written by the event consumer.
    let mut state = frozen.state;
    state.lastcheck.as_mut().context("scheduler checkpoint")?["scc_operator_events"] =
        json!({"sequence": 1, "target": {"sequence": 1, "id": 42}});
    state.dirty = true;
    let mut tx = f.pool().begin().await?;
    PgPrpaState
        .store_if_changed(&mut tx, &f.epoch, &target, &state)
        .await?;
    tx.commit().await?;
    f.states.insert(target.repository_id, state);
    check(&mut f, BOUNDED, None, 0).await?;
    let reopened = active(&f, BOUNDED).await?;
    assert_ne!(reopened.version.generation, initial.version.generation);
    assert_eq!(reopened.wave, 1);
    check(&mut f, BOUNDED, Some(&reopened), MEMBERS.len()).await?;
    let dispatched = active(&f, BOUNDED).await?;
    check(&mut f, BOUNDED, Some(&dispatched), 0).await?;
    assert_eq!(active(&f, BOUNDED).await?.version, dispatched.version);
    let mut conn = f.pool().acquire().await?;
    let slots = ledger::spent_slots(&mut conn, &target, reopened.version.generation).await?;
    assert_eq!(slots.len(), MEMBERS.len());
    assert!(
        slots
            .iter()
            .all(|slot| slot.wave == 1 && slot.outcome.is_none())
    );
    drop(conn);
    assert!(f.events("repo.finished").await?.is_empty());
    f.close().await;
    Ok(())
}
