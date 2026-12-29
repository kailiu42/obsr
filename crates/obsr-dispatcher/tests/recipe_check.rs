#![cfg(feature = "testing")]

mod common;

use common::{Fixture, assign, reply, resume};
use obsr_dispatcher::testing::{WORKER_BEARER, hello};
use obsr_model::xml::{self, BuildInfo};
use obsr_proto::RESOURCE_PROTOCOL_REVISION;
use obsr_proto::recipe_check::RecipeCheckFormat;
use obsr_proto::worker::v1::{CancelMode, ExecutionClass, session_response::Message};

#[tokio::test]
async fn losing_the_frozen_recipe_capability_does_not_rotate_the_live_lease() {
    let fixture = Fixture::start().await;
    let replica = fixture.replica(None).await;
    fixture
        .jobs
        .enqueue_with_buildinfo(
            "recoverable",
            false,
            r#"<buildinfo project="Test" repository="standard" package="recoverable">
                <arch>x86_64</arch><srcmd5>0123456789abcdef0123456789abcdef</srcmd5>
                <check>0</check>
            </buildinfo>"#,
        )
        .await
        .expect("enqueue frozen check policy");

    let mut capable = hello("original", 1);
    capable.protocol_revision = RESOURCE_PROTOCOL_REVISION;
    capable.execution_class = ExecutionClass::Kvm.into();
    capable
        .capabilities
        .push(RecipeCheckFormat::Rpm.capability().into());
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
