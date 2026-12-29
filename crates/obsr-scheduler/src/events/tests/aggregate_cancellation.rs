use std::collections::BTreeSet;

use anyhow::{Context as _, Result};
use obsr_db::build::jobs::{
    BuildJobRepository, CancelMode, CancelOutcome, NewBuildJob, PgBuildJobs,
};
use obsr_db::build::meta::meta_md5;
use obsr_db::build::scc::ledger::{
    self, Component, Dispatch, Dispatched, Guard, Start, Started, Stop,
};
use obsr_db::build::scc::policy::write_policy;
use obsr_db::build::{SchedulerEpoch, Target};
use obsr_db::leader::LeaderElector;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::testing::TestDb;
use obsr_model::events::{BuildCancelledV1, Event, SccSlotOutcome};
use obsr_model::scc::{ArtifactRef, PolicyMode, PolicyOptions, PolicyRevision};
use obsr_model::types::{JobId, Prpa};
use serde_json::json;
use sqlx::PgTransaction;
use time::{Duration, OffsetDateTime};

use super::{apply, cross_arch_aggregate};
use crate::core::lookat::Lookat;
use crate::runtime::fixtures::{Fixture, META, SRCMD5};
use crate::state::ArchState;

#[tokio::test]
async fn cross_arch_aggregate_wakes_for_ordinary_but_not_private_cancellation() -> Result<()> {
    let test = TestDb::start().await;
    let fixture = Fixture::new(test.db()).await;
    let mut tx = test.db().pool().begin().await?;
    let (project, upstream) = cross_arch_aggregate(&mut tx, &fixture).await?;
    let leadership = LeaderElector::new(test.db())
        .acquire(&SchedulerEpoch::election_name(&upstream.arch), "upstream")
        .await?
        .context("own upstream scheduler election")?;
    let owner = SchedulerEpoch {
        arch: upstream.arch.clone(),
        epoch: leadership.epoch(),
    };
    let provider = PgPackages
        .create(&mut tx, project, &"provider".parse()?)
        .await?;
    let package = "provider:tools".parse()?;
    let target: Prpa = "Project/upstream/aarch64".parse()?;
    let policy = write_policy(
        &mut tx,
        project,
        PolicyRevision(0),
        PolicyOptions {
            mode: Some(PolicyMode::Bounded),
            ..PolicyOptions::default()
        },
        &"tester".parse()?,
    )
    .await?;
    let Started::New(generation, runs) = ledger::start(
        &mut tx,
        &owner,
        &upstream,
        Start {
            events: &["source:provider"],
            policy_revision: policy.revision,
            stable: None,
            replaces: &[],
            components: &[Component {
                key: "ring",
                graph_hash: "graph",
                members: std::slice::from_ref(&package),
                candidate: None,
            }],
        },
    )
    .await?
    else {
        anyhow::bail!("expected a generation");
    };
    let [run] = runs.as_slice() else {
        anyhow::bail!("expected one run");
    };
    let sha256 = "ab".repeat(32);
    let actual = ArtifactRef {
        key: format!("scc/inputs/{sha256}"),
        sha256,
        size_bytes: 1,
    };
    let source = SRCMD5.parse()?;
    let meta = meta_md5(META);
    let job = NewBuildJob {
        target: &upstream,
        package_name: &package,
        job_name: "Project::upstream::provider:tools",
        srcmd5: &source,
        verifymd5: None,
        rev: None,
        versrel: "1-1",
        recipe_type: None,
        recipe_max_jobs: None,
        bcnt: 1,
        reason: None,
        buildinfo: "<buildinfo/>",
        meta: META,
        meta_md5: &meta,
        sign: false,
        dispatch_score: 0.0,
    };
    let Dispatched::New(private, _) = ledger::dispatch(
        &mut tx,
        &owner,
        Guard {
            run: *run,
            stable: None,
        },
        Dispatch {
            job,
            producer_id: provider.id,
            actual: &actual,
            input_view: None,
        },
    )
    .await?
    else {
        anyhow::bail!("expected a private job");
    };
    let cancellation = cancel(&mut tx, &owner, &target, private).await?;
    let mut dependent_state = ArchState::default();
    dependent_state.reload(&mut tx, &fixture.epoch.arch).await?;
    assert_cancellation_wake(
        &mut tx,
        &fixture.epoch,
        &mut dependent_state,
        cancellation.clone(),
        None,
    )
    .await?;
    let slots = ledger::spent_slots(&mut tx, &upstream, generation).await?;
    let [slot] = slots.as_slice() else {
        anyhow::bail!("expected private slot before owner settlement");
    };
    assert_eq!(slot.outcome, None, "remote scheduler settled the slot");

    let mut owner_state = ArchState::default();
    owner_state.reload(&mut tx, &owner.arch).await?;
    assert_cancellation_wake(
        &mut tx,
        &owner,
        &mut owner_state,
        cancellation.clone(),
        Some(&upstream),
    )
    .await?;
    let slots = ledger::spent_slots(&mut tx, &upstream, generation).await?;
    let [slot] = slots.as_slice() else {
        anyhow::bail!("expected private slot after owner settlement");
    };
    assert_eq!(
        slot.outcome.as_deref(),
        Some(SccSlotOutcome::Failed.as_str())
    );

    let run = ledger::read_run(&mut tx, &upstream, run.id)
        .await?
        .context("run after owner settlement")?;
    ledger::stop(
        &mut tx,
        &owner,
        &upstream,
        Guard {
            run: run.version,
            stable: None,
        },
        Stop::Failed,
        &json!({}),
    )
    .await?;
    let cutoff = OffsetDateTime::now_utc() + Duration::minutes(1);
    assert_eq!(
        ledger::retire_terminal(&mut tx, &upstream, cutoff).await?,
        1
    );
    assert!(
        ledger::spent_slots(&mut tx, &upstream, generation)
            .await?
            .is_empty()
    );
    assert_cancellation_wake(
        &mut tx,
        &fixture.epoch,
        &mut dependent_state,
        cancellation,
        None,
    )
    .await?;

    // Policy and snapshot presence alone do not make an ordinary job private.
    let ordinary = PgBuildJobs.create(&mut tx, &owner, job).await?;
    ledger::record_actual_inputs(&mut tx, ordinary, &actual).await?;
    let cancellation = cancel(&mut tx, &owner, &target, ordinary).await?;
    assert_cancellation_wake(
        &mut tx,
        &fixture.epoch,
        &mut dependent_state,
        cancellation,
        Some(&fixture.target),
    )
    .await?;

    tx.commit().await?;
    drop(leadership);
    drop(fixture);
    test.close().await;
    Ok(())
}

async fn cancel(
    tx: &mut PgTransaction<'_>,
    owner: &SchedulerEpoch,
    target: &Prpa,
    id: JobId,
) -> Result<BuildCancelledV1> {
    let location = PgBuildJobs.locate(tx, id).await?.context("locate job")?;
    assert_eq!(
        PgBuildJobs
            .cancel(tx, owner, location.job, CancelMode::Discard)
            .await?,
        CancelOutcome::Cancelled
    );
    Ok(BuildCancelledV1::new(
        target.clone(),
        location.package_name,
        id,
        location.job.attempt,
    ))
}

async fn assert_cancellation_wake(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    state: &mut ArchState,
    cancellation: BuildCancelledV1,
    expected: Option<&Target>,
) -> Result<()> {
    let mut queue = Lookat::default();
    let mut dirty = BTreeSet::new();
    epoch.fence(tx).await?;
    apply(
        (
            Event::BuildCancelledV1(cancellation),
            OffsetDateTime::UNIX_EPOCH,
            1,
        ),
        epoch,
        state,
        &mut queue,
        &mut dirty,
        tx,
    )
    .await?;
    let expected = expected.map(|target| target.repository_id);
    assert_eq!(queue.pop(0), expected);
    assert_eq!(queue.pop(0), None);
    assert!(dirty.into_iter().eq(expected));
    Ok(())
}
