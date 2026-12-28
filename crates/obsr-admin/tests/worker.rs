mod common;

use std::time::Duration;

use obsr_db::build::workers::{PgWorkers, WorkerAvailability, WorkerHello, WorkerRepository};
use obsr_db::testing::TestDb;
use obsr_db::wakeup::{PgWakeupBus, Subscription, Topic, Wakeup, WakeupBus};
use tempfile::tempdir;
use tokio::time::timeout;

use common::{DatabaseYaml, admin};

#[tokio::test]
async fn clears_worker_badhost_without_enabling_worker_and_notifies_dispatch() -> anyhow::Result<()>
{
    let db = TestDb::start().await;
    let dir = tempdir()?;
    let config = DatabaseYaml::from_fixture(&db)?.write(dir.path())?;
    let worker_id = "builder:rack-1/host-1";
    let worker = WorkerHello {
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
    };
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
