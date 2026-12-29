mod common;

use std::process::Output;
use std::time::Duration;

use obsr_db::build::diagnostic_queue::{QueueFilter, QueueJob};
use obsr_db::build::jobs::{BuildJobSelector, BuildJobState, PgBuildJobQueue};
use obsr_db::build::workers::{
    PgWorkers, Worker, WorkerAvailability, WorkerHello, WorkerRepository,
};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::testing::{TestDb, seed_scheduled_build_job, worker_badhost_generation};
use obsr_db::wakeup::{PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use tempfile::tempdir;
use tokio::time::timeout;

use common::{DatabaseYaml, admin};

fn worker_hello(worker_id: &str) -> anyhow::Result<WorkerHello> {
    Ok(WorkerHello {
        worker_id: worker_id.to_owned(),
        pool: "default".to_owned(),
        host_arch: "x86_64".parse()?,
        build_arches: vec!["x86_64".parse()?],
        hardware: None,
        sandbox: "kvm".to_owned(),
        host_labels: Vec::new(),
        linux: None,
        worker_version: "1.0.0".to_owned(),
        protocol_revision: 1,
        slots: 1,
        capacity: None,
        execution_class: None,
        capabilities: Default::default(),
    })
}

async fn read_job(queue: &PgBuildJobQueue, filter: QueueFilter<'_>) -> anyhow::Result<QueueJob> {
    let [job]: [_; 1] = queue
        .diagnostic_queue(filter, None, 2)
        .await?
        .jobs
        .try_into()
        .expect("one job with the original ID");
    Ok(job)
}

fn assert_success(output: &Output, stdout: &str) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, stdout.as_bytes());
    assert!(output.stderr.is_empty());
}

#[tokio::test]
async fn worker_availability_preserves_registration_and_lease() -> anyhow::Result<()> {
    let db = TestDb::start().await;
    let dir = tempdir()?;
    let config = DatabaseYaml::from_fixture(&db)?.write(dir.path())?;
    let worker_id = "builder:rack-1/host-1";
    let near_id = "builder:rack-1/host-10";
    let unknown_id = "builder:rack-1/host";
    let incarnation = "worker-test-incarnation";
    let pool = db.db().pool();
    let mut tx = pool.begin().await?;
    for id in [worker_id, near_id] {
        PgWorkers
            .register(&mut tx, &worker_hello(id)?, "worker-pool")
            .await?;
        PgWorkers
            .register_incarnation(&mut tx, id, Some(incarnation))
            .await?;
        PgWorkers.clear_badhost(&mut tx, id).await?;
    }
    PgWorkers
        .set_disabled(
            &mut tx,
            near_id,
            WorkerAvailability::Disabled {
                reason: Some("separate worker maintenance"),
            },
        )
        .await?;
    let original_worker = PgWorkers
        .get(&mut tx, worker_id)
        .await?
        .expect("registered target worker");
    let original_near = PgWorkers
        .get(&mut tx, near_id)
        .await?
        .expect("registered neighboring worker");
    let original_generation = worker_badhost_generation(&mut *tx, worker_id).await?;
    let near_generation = worker_badhost_generation(&mut *tx, near_id).await?;
    tx.commit().await?;

    let selector = BuildJobSelector {
        worker_incarnation: Some(incarnation.to_owned()),
        arch: "x86_64".parse()?,
        host_arch: "x86_64".parse()?,
        session_id: "worker-test-session".to_owned(),
    };
    let job_id = seed_scheduled_build_job(pool, &selector.arch).await?;
    let filter = QueueFilter {
        job_id: Some(job_id),
        ..QueueFilter::default()
    };
    let queue = PgBuildJobQueue::new(db.db());
    let claims = queue
        .claim(&selector, 1, Duration::from_secs(600), worker_id)
        .await?;
    let [claim]: [_; 1] = claims.try_into().expect("one eligible scheduled job");
    let original_job = read_job(&queue, filter).await?;
    assert_eq!(original_job.job, claim.item.lease.job);
    assert_eq!(original_job.state, BuildJobState::Dispatched);
    assert_eq!(original_job.worker_id.as_deref(), Some(worker_id));
    let original_lease = original_job.lease.expect("active job has a lease");
    assert_eq!(original_lease.id, claim.item.lease.lease_id);
    assert_eq!(original_lease.expires_at, claim.lease_expires_at);

    let command = |action: &str| {
        let mut cmd = admin();
        cmd.args(["worker", action, "--config"]).arg(&config);
        cmd
    };
    let readback = async || -> anyhow::Result<Worker> {
        let mut conn = pool.acquire().await?;
        let [worker, near]: [_; 2] = PgWorkers
            .list(&mut conn)
            .await?
            .try_into()
            .expect("only the two original workers are registered");
        assert_eq!(worker.hello, original_worker.hello);
        assert_eq!(worker.auth_subject, original_worker.auth_subject);
        assert_eq!(worker.first_seen_at, original_worker.first_seen_at);
        assert_eq!(worker.registered_at, original_worker.registered_at);
        assert_eq!(near, original_near);
        assert_eq!(
            worker_badhost_generation(&mut *conn, worker_id).await?,
            original_generation
        );
        assert_eq!(
            worker_badhost_generation(&mut *conn, near_id).await?,
            near_generation
        );
        drop(conn);
        assert_eq!(read_job(&queue, filter).await?, original_job);
        Ok(worker)
    };

    let maintenance = "maintenance window";
    let final_reason = "keep disabled until cleared";
    let mut first_disabled_at = None;
    for reason in [
        Some(maintenance),
        Some(maintenance),
        Some("cooling repair"),
        None,
        Some(final_reason),
    ] {
        let mut disable = command("disable");
        disable.arg(worker_id);
        if let Some(reason) = reason {
            disable.args(["--reason", reason]);
        }
        assert_success(
            &disable.output()?,
            &format!("Disabled worker {worker_id}\n"),
        );
        let worker = readback().await?;
        let disabled_at = worker.disabled_at.expect("target worker is disabled");
        assert_eq!(disabled_at, *first_disabled_at.get_or_insert(disabled_at));
        assert_eq!(worker.disabled_reason.as_deref(), reason);
    }

    for action in ["disable", "enable"] {
        let unknown = command(action).arg(unknown_id).output()?;
        assert_eq!(unknown.status.code(), Some(1));
        assert!(unknown.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&unknown.stderr)
                .contains(&format!("unknown worker {unknown_id}"))
        );
        let worker = readback().await?;
        assert_eq!(worker.disabled_at, first_disabled_at);
        assert_eq!(worker.disabled_reason.as_deref(), Some(final_reason));
    }

    for (action, args, error) in [
        ("disable", &[][..], "required"),
        ("enable", &[][..], "required"),
        (
            "enable",
            &[worker_id, "--reason", "invalid"][..],
            "--reason",
        ),
    ] {
        let invalid = command(action).args(args).output()?;
        assert_eq!(invalid.status.code(), Some(2));
        assert!(invalid.stdout.is_empty());
        assert!(String::from_utf8_lossy(&invalid.stderr).contains(error));
        let worker = readback().await?;
        assert_eq!(worker.disabled_at, first_disabled_at);
        assert_eq!(worker.disabled_reason.as_deref(), Some(final_reason));
    }

    for _ in 0..2 {
        let output = command("enable").arg(worker_id).output()?;
        assert_success(&output, &format!("Enabled worker {worker_id}\n"));
        assert_eq!(readback().await?, original_worker);
    }

    let renewal = queue.renew(&claim, Duration::from_secs(1200)).await?;
    assert_eq!(renewal.cancel, None);
    assert!(renewal.lease_expires_at > original_lease.expires_at);
    let mut renewed_job = original_job;
    renewed_job
        .lease
        .as_mut()
        .expect("active job has a lease")
        .expires_at = renewal.lease_expires_at;
    assert_eq!(read_job(&queue, filter).await?, renewed_job);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn clears_worker_badhost_without_enabling_worker_and_notifies_dispatch() -> anyhow::Result<()>
{
    let db = TestDb::start().await;
    let dir = tempdir()?;
    let config = DatabaseYaml::from_fixture(&db)?.write(dir.path())?;
    let worker_id = "builder:rack-1/host-1";
    let worker = worker_hello(worker_id)?;
    let pool = db.db().pool();
    let mut tx = pool.begin().await?;
    PgWorkers.register(&mut tx, &worker, "worker-pool").await?;
    PgWorkers
        .set_disabled(
            &mut tx,
            worker_id,
            WorkerAvailability::Disabled {
                reason: Some("maintenance"),
            },
        )
        .await?;
    let disabled = PgWorkers
        .get(&mut tx, worker_id)
        .await?
        .expect("registered worker");
    tx.commit().await?;

    let bus = PgWakeupBus::connect(db.db()).await?;
    let mut dispatch = bus.subscribe(&[Topic::Dispatch]).await?;
    let clear = |id: &str| {
        admin()
            .args(["worker", "clear-badhost", id, "--config"])
            .arg(&config)
            .output()
    };
    let unknown = clear("missing")?;
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown worker missing"));

    for generation in [1, 2] {
        let output = clear(worker_id)?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout)?.trim(),
            format!("Cleared badhost for worker {worker_id} (generation {generation})")
        );
        assert_eq!(
            timeout(Duration::from_secs(3), dispatch.recv()).await?,
            Some(Wakeup::Hint {
                topic: Topic::Dispatch,
                hint: format!("badhost-cleared:{worker_id}"),
            })
        );
    }

    let mut conn = pool.acquire().await?;
    let cleared = PgWorkers
        .get(&mut conn, worker_id)
        .await?
        .expect("registered worker");
    assert_eq!(cleared.disabled_at, disabled.disabled_at);
    assert_eq!(cleared.disabled_reason.as_deref(), Some("maintenance"));
    drop(conn);
    drop(bus);
    db.close().await;
    Ok(())
}
