#![cfg(feature = "testing")]
#![allow(clippy::unwrap_used, reason = "assert fixture operations succeed")]

mod common;

use obsr_db::build::jobs::{JobLease, PgBuildJobs};
use obsr_model::types::{GrantRecord, IsolationPolicy, ResourcePolicy, SizingMode};
use obsr_proto::worker::v1::{
    AssignJob, ExecutionClass, Ready, ResourceVector, session_request::Message,
};

use common::{Fixture, assigned};
use obsr_dispatcher::testing::{WORKER_BEARER, hello, settings};

#[tokio::test]
async fn shadow_and_off_send_the_same_static_assignment() {
    let (off, off_record) = claim(SizingMode::Off, None).await;
    let (shadow, shadow_record) = claim(SizingMode::Shadow, None).await;
    assert_eq!(fixed_fields(off), fixed_fields(shadow));
    assert_eq!(off_record.actual, shadow_record.actual);
    assert_eq!(
        off_record.actual.jobs, 2,
        "maxjobs caps recorded static jobs"
    );
    assert_eq!(off_record.mode, SizingMode::Off);
    assert!(off_record.shadow.is_none());
    assert_eq!(shadow_record.mode, SizingMode::Shadow);
    let quote = shadow_record
        .shadow
        .expect("no profile is needed for a static quote");
    assert!(quote.jobs <= 2);
    assert!(quote.charged.memory_bytes > 0);

    let (assignment, record) = claim(SizingMode::Enforce, Some(1)).await;
    assert!(assignment.grant.is_none());
    assert_eq!(
        record.mode,
        SizingMode::Shadow,
        "enforcement is not enabled yet"
    );
    let quote = record
        .shadow
        .expect("a tiny cap does not prevent recording the quote");
    assert_eq!(quote.cpu_limit_millis, 1);
    assert_eq!(record.actual.jobs, 2);
}

fn fixed_fields(assignment: AssignJob) -> AssignJob {
    AssignJob {
        job_id: 0,
        lease_id: 0,
        lease_expires_at: 0,
        capability_token: String::new(),
        ..assignment
    }
}

async fn claim(mode: SizingMode, cap_cpu: Option<u64>) -> (AssignJob, GrantRecord) {
    let fixture = Fixture::start().await;
    fixture
        .jobs
        .set_policy(&ResourcePolicy {
            isolation_policy: Some(IsolationPolicy::Any),
            cap_cpu,
            ..ResourcePolicy::default()
        })
        .await
        .unwrap();
    let job = fixture.jobs.enqueue_priced("static-spec", 2).await.unwrap();
    let mut settings = settings();
    settings.sizing.pools.insert(
        "fixture".into(),
        serde_json::from_value(serde_json::json!({"mode": mode})).unwrap(),
    );
    let replica = fixture.replica_with(fixture.db().clone(), settings).await;
    let mut hello = hello("podman", 4);
    hello.protocol_revision = 2;
    hello.execution_class = ExecutionClass::Container.into();
    hello.sandbox = "podman".into();
    hello.capacity = Some(ResourceVector {
        cpu_millis: 4_000,
        memory_bytes: 8 << 30,
        disk_bytes: 20 << 30,
    });
    let (mut worker, welcome) = replica.connect(WORKER_BEARER, hello).await;
    assert_eq!(welcome.protocol_revision, 2);
    worker
        .send(Message::Ready(Ready {
            free_slots: 1,
            free: Some(ResourceVector {
                cpu_millis: 4_000,
                memory_bytes: 0,
                disk_bytes: 0,
            }),
        }))
        .await
        .unwrap();
    let assignment = assigned(&mut worker).await;
    assert!(assignment.grant.is_none());
    let lease = JobLease::from_wire(assignment.job_id, assignment.attempt, assignment.lease_id)
        .expect("valid lease");
    assert_eq!(lease.job.id, job);
    let record = {
        let mut conn = fixture.db().pool().acquire().await.unwrap();
        PgBuildJobs
            .resource_grant(&mut conn, lease.job)
            .await
            .unwrap()
            .unwrap()
    };
    drop((worker, replica));
    fixture.close().await;
    (assignment, record)
}
