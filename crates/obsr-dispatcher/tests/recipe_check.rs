#![cfg(feature = "testing")]

mod common;

use common::{Fixture, assign, reply, resume};
use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, PgBuildJobs};
use obsr_dispatcher::testing::{WORKER_BEARER, hello};
use obsr_model::types::JobId;
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::RESOURCE_PROTOCOL_REVISION;
use obsr_proto::recipe_check::RecipeCheckFormat;
use obsr_proto::worker::v1::{CancelMode, ExecutionClass, Hello, session_response::Message};

async fn enqueue_rpm(fixture: &Fixture, package: &str, check: bool) -> anyhow::Result<JobId> {
    let check = u8::from(check);
    fixture
        .jobs
        .enqueue_with_buildinfo(
            package,
            false,
            &format!(
                r#"<buildinfo project="Test" repository="standard" package="{package}">
                <arch>x86_64</arch><srcmd5>0123456789abcdef0123456789abcdef</srcmd5>
                <file>{package}.spec</file><check>{check}</check>
            </buildinfo>"#
            ),
        )
        .await
}

fn check_worker(id: &str, format: RecipeCheckFormat) -> Hello {
    Hello {
        protocol_revision: RESOURCE_PROTOCOL_REVISION,
        execution_class: ExecutionClass::Kvm.into(),
        capabilities: vec![format.capability().into()],
        ..hello(id, 1)
    }
}

#[tokio::test]
async fn mixed_workers_skip_disabled_rpm_checks_without_taking_a_lease() -> anyhow::Result<()> {
    let fixture = Fixture::start().await;
    let disabled = enqueue_rpm(&fixture, "disabled", false).await?;
    let enabled_first = enqueue_rpm(&fixture, "enabled-first", true).await?;
    let enabled_second = enqueue_rpm(&fixture, "enabled-second", true).await?;
    sqlx::query("UPDATE build_jobs SET dispatch_score = 100 WHERE id = $1")
        .bind(disabled.get())
        .execute(fixture.db().pool())
        .await?;
    let replica = fixture.replica(None).await;
    let (mut legacy, _) = replica.connect(WORKER_BEARER, hello("legacy", 1)).await;
    let (mut wrong, _) = replica
        .connect(
            WORKER_BEARER,
            check_worker("debian", RecipeCheckFormat::Debian),
        )
        .await;

    for (worker, expected) in [(&mut legacy, enabled_first), (&mut wrong, enabled_second)] {
        let offer = assign(worker).await;
        assert_eq!(offer.job_id, expected.get().cast_unsigned());
        let info: BuildInfo = xml::from_str(str::from_utf8(&offer.buildinfo)?)?;
        assert_eq!(info.check, Some(true));

        let mut conn = fixture.db().pool().acquire().await?;
        let skipped = PgBuildJobs
            .dispatch_inputs(&mut conn, disabled)
            .await?
            .expect("disabled job remains queued");
        assert_eq!(skipped.state, BuildJobState::Scheduled);
        assert_eq!(skipped.job.attempt.get(), 0);
        assert!(skipped.lease_id.is_none());
    }

    let (mut rpm, _) = replica
        .connect(WORKER_BEARER, check_worker("rpm", RecipeCheckFormat::Rpm))
        .await;
    let offer = assign(&mut rpm).await;
    assert_eq!(offer.job_id, disabled.get().cast_unsigned());
    assert_eq!(offer.attempt, 1);
    let info: BuildInfo = xml::from_str(str::from_utf8(&offer.buildinfo)?)?;
    assert_eq!(info.check, Some(false));

    drop((legacy, wrong, rpm, replica));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn losing_the_frozen_recipe_capability_does_not_rotate_the_live_lease() {
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    enqueue_rpm(&fixture, "recoverable", false)
        .await
        .expect("enqueue frozen check policy");

    let mut capable = check_worker("original", RecipeCheckFormat::Rpm);
    let (mut first, _) = replica.connect(WORKER_BEARER, capable.clone()).await;
    let original = assign(&mut first).await;
    let info: BuildInfo = xml::from_str(str::from_utf8(&original.buildinfo).expect("UTF-8"))
        .expect("worker-facing buildinfo");
    assert_eq!(info.check, Some(false));

    let mut downgraded = capable.clone();
    downgraded.capabilities = vec![RecipeCheckFormat::Debian.capability().into()];
    downgraded.resume.push(resume(&original));
    let (mut rejected, _) = replica.connect(WORKER_BEARER, downgraded).await;
    let Message::CancelJob(cancel) = reply(&mut rejected).await else {
        panic!("a different recipe capability must not suffice for RPM");
    };
    assert_eq!(cancel.job_id, original.job_id);
    assert_eq!(cancel.mode, CancelMode::Discard as i32);

    capable.resume.push(resume(&original));
    let (mut successor, _) = replica.connect(WORKER_BEARER, capable).await;
    let Message::LeaseRenewed(replacement) = reply(&mut successor).await else {
        panic!("a capable session must still be able to resume the original attempt");
    };
    assert_eq!(replacement.job_id, original.job_id);
    assert_eq!(replacement.attempt, original.attempt);
    assert_eq!(replacement.lease_id, original.lease_id + 1);

    drop((first, rejected, successor, replica));
    fixture.close().await;
}
