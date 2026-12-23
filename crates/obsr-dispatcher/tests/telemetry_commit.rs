#![cfg(feature = "testing")]

mod common;

use std::time::Duration;

use common::{DEADLINE, Fixture, assign, failed_result};
use obsr_db::build::profiles::load_batch;
use obsr_db::build::telemetry::package_history;
use obsr_db::testing::TestRedis;
use obsr_dispatcher::reaper;
use obsr_dispatcher::testing::{WORKER_BEARER, hello, rpc_request};
use obsr_model::types::{BuildOutcome, FailureClass, TelemetryLogFeatures};
use obsr_proto::worker::v1::{CommitResultStatus, ExecutionClass, LogSignal, ResourceTelemetry};
use tokio::time::{sleep, timeout};

#[tokio::test]
async fn malformed_values_do_not_block_commit_or_replace_accepted_evidence() -> anyhow::Result<()> {
    let fixture = Fixture::start().await;
    let redis = TestRedis::start().await;
    let replica = fixture.replica(Some(redis.redis().clone())).await;
    let id = fixture.jobs.enqueue_priced("telemetry", 1).await?;
    let mut hello = hello("telemetry-worker", 1);
    hello.protocol_revision = 2;
    hello.execution_class = ExecutionClass::Kvm.into();
    let (mut worker, welcome) = replica.connect(WORKER_BEARER, hello).await;
    assert_eq!(welcome.protocol_revision, 2);
    let job = assign(&mut worker).await;

    let mut log_signals = vec![i32::MAX; 12_000];
    log_signals.extend([
        LogSignal::KernelOom as i32,
        LogSignal::KernelOom as i32,
        LogSignal::ParallelRace as i32,
    ]);
    let mut submit = failed_result(&job);
    submit.telemetry = Some(ResourceTelemetry {
        main_wall_ms: Some(u64::MAX),
        main_cpu_ms: Some(0),
        setup_cpu_ms: Some(u64::MAX),
        post_wall_ms: Some(30 * 24 * 60 * 60 * 1000),
        working_set_peak_bytes: Some(u64::MAX),
        disk_peak_bytes: Some(1 << 50),
        disk_evictions: Some(1),
        memory_pressure_us: Some(u64::MAX),
        log_signals,
        evidence: format!("sen\0sitive{}", "界".repeat(4096)),
        ..ResourceTelemetry::default()
    });
    assert!(!format!("{submit:?}").contains("sitive"));

    let mut client = replica.rpc();
    for (request, expected) in [
        (submit, CommitResultStatus::Accepted),
        (
            obsr_proto::worker::v1::CommitResultRequest {
                telemetry: Some(ResourceTelemetry {
                    oom_kills: Some(1),
                    evidence: "different retry evidence".into(),
                    ..ResourceTelemetry::default()
                }),
                ..failed_result(&job)
            },
            CommitResultStatus::AlreadyCommitted,
        ),
    ] {
        let request = rpc_request(request, WORKER_BEARER, Some(&job.capability_token))?;
        let result = timeout(DEADLINE, client.commit_result(request))
            .await??
            .into_inner();
        assert_eq!(result.status, expected as i32);
    }

    let mut connection = fixture.db().pool().acquire().await?;
    let samples = package_history(
        &mut connection,
        &fixture.jobs.target,
        &"telemetry".parse()?,
        10,
    )
    .await?;
    let [row] = samples.as_slice() else {
        panic!("expected a single accepted telemetry row, got {samples:?}");
    };
    assert_eq!(row.job.id, id);
    assert_eq!(row.outcome, BuildOutcome::Failed);
    let sample = &row.observations;
    assert_eq!(sample.failure_class, Some(FailureClass::DiskStrong));
    assert_eq!(sample.main_wall_ms, None);
    assert_eq!(sample.main_cpu_ms, Some(0));
    assert_eq!(sample.post_ms, Some(30 * 24 * 60 * 60 * 1000));
    assert_eq!(sample.working_set_peak, None);
    assert_eq!(sample.disk_peak, Some(1 << 50));
    let metadata = sample.metadata.as_ref().expect("known log features");
    assert_eq!(metadata.setup_cpu_ms, None);
    assert_eq!(metadata.memory_psi_some_us, None);
    assert_eq!(
        metadata.log_features,
        Some(TelemetryLogFeatures {
            kernel_oom: Some(true),
            enospc: Some(false),
            suspected_race: Some(true),
        })
    );
    let evidence = sample.evidence.as_deref().expect("bounded evidence");
    assert_eq!(evidence, format!("sensitive{}", "界".repeat(1362)));
    assert!(!format!("{row:?}").contains("sensitive"));

    // The accepted result is already durable even before a leader folds it.
    let package = "telemetry".parse()?;
    let keys = [(fixture.jobs.target.repository_id, &package)];
    let arch = &fixture.jobs.target.arch;
    assert!(load_batch(&mut connection, arch, &keys).await?[0].is_none());
    let leader = tokio::spawn(reaper::run(replica.gateway.clone()));
    let profile = timeout(DEADLINE, async {
        loop {
            if let Some(profile) = load_batch(&mut connection, arch, &keys)
                .await?
                .pop()
                .flatten()
            {
                break Ok::<_, obsr_db::build::BuildError>(profile);
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    let [folded] = profile.samples.as_slice() else {
        panic!("expected one folded attempt, got {:?}", profile.samples);
    };
    assert_eq!(folded.job_id, id.get());
    assert_eq!(folded.failure_class, Some(FailureClass::DiskStrong));

    drop(connection);
    drop(worker);
    drop(replica);
    leader.await?;
    fixture.close().await;
    redis.close().await;
    Ok(())
}
