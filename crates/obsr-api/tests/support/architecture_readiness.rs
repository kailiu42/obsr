use std::sync::Arc;

use futures_util::future::BoxFuture;
use obsr_api::{Api, WorkerStatusReads, build::BuildReadError};
use obsr_backend::Backend;
use obsr_db::{
    build::workers::{
        PgWorkers, WorkerAvailability, WorkerHello, WorkerRepository as _,
        next_component_registration,
    },
    pool::Db,
    redis::{DaemonHeartbeat, DaemonKind, DaemonState, Redis},
};
use obsr_model::{
    types::Arch,
    xml::{self, WorkerStatus},
};
use serde_json::{Value, json};
use tokio::sync::OnceCell;

use super::workers::Workers;

fn arch(name: &str) -> Arch {
    name.parse().expect("fixture architecture")
}

fn worker_hello(id: &str, host: &str, targets: &[&str]) -> WorkerHello {
    WorkerHello {
        worker_id: id.into(),
        pool: "default".into(),
        host_labels: Vec::new(),
        host_arch: arch(host),
        build_arches: targets.iter().map(|target| arch(target)).collect(),
        hardware: None,
        sandbox: "test".into(),
        linux: None,
        worker_version: "1.0.0".into(),
        protocol_revision: 1,
        slots: 1,
        capacity: None,
        execution_class: None,
        capabilities: Default::default(),
    }
}

async fn publish_worker_heartbeat(redis: &Redis, id: &str, generation: i64) {
    redis
        .register_worker_build(id, generation, "session", None)
        .await
        .expect("register worker component heartbeat");
    assert!(
        redis
            .refresh_worker_build(id, "session")
            .await
            .expect("publish worker component heartbeat")
    );
}

async fn publish_scheduler(redis: &Redis, name: &str, instance: &str, state: DaemonState) {
    redis
        .set_daemon_heartbeat(&DaemonHeartbeat {
            kind: DaemonKind::Scheduler,
            arch: Some(arch(name)),
            instance: instance.into(),
            started_at: 1,
            state,
            scheduler: None,
        })
        .await
        .expect("publish scheduler heartbeat without queue stats");
}

pub async fn configure(api: Api, db: &Db, redis: &Redis) -> Api {
    let mut tx = db.pool().begin().await.expect("begin worker setup");
    let mut heartbeats = Vec::new();
    for (id, host, targets, reports_components) in [
        ("busy", "x86_64", &["i586", "i586"][..], true),
        ("disabled", "aarch64", &["aarch64"][..], true),
        ("offline", "x86_64", &["s390x"][..], true),
        ("legacy-idle", "armv7l", &["armv7l"][..], false),
        ("legacy-unknown", "ppc64le", &["ppc64le"][..], false),
    ] {
        PgWorkers
            .register(
                &mut tx,
                &worker_hello(id, host, targets),
                "readiness-fixture",
            )
            .await
            .expect("register fixture worker");
        if reports_components {
            let generation = next_component_registration(&mut tx, id)
                .await
                .expect("record component registration generation");
            if id != "offline" {
                heartbeats.push((id, generation));
            }
        }
    }
    PgWorkers
        .set_disabled(
            &mut tx,
            "disabled",
            WorkerAvailability::Disabled { reason: None },
        )
        .await
        .expect("disable a live worker");
    tx.commit().await.expect("commit fixture workers");

    for (id, generation) in heartbeats {
        publish_worker_heartbeat(redis, id, generation).await;
    }
    for (name, instance, state) in [
        ("aarch64", "running", DaemonState::Running),
        ("armv7l", "booting", DaemonState::Booting),
        ("i586", "a-booting", DaemonState::Booting),
        ("i586", "z-running", DaemonState::Running),
        ("ppc64le", "running", DaemonState::Running),
        ("x86_64", "running", DaemonState::Running),
    ] {
        publish_scheduler(redis, name, instance, state).await;
    }

    let snapshot = xml::from_str(
        r#"<workerstatus>
            <building workerid="busy" hostarch="x86_64" arch="i586" starttime="11" project="Missing" repository="standard" package="first"/>
            <building workerid="busy" hostarch="x86_64" arch="i586" starttime="12" project="Missing" repository="standard" package="second"/>
            <idle workerid="legacy-idle" hostarch="armv7l"/>
            <idle workerid="legacy-idle" hostarch="armv7l"/>
            <away workerid="disabled" hostarch="aarch64"/>
        </workerstatus>"#,
    )
    .expect("fixture worker snapshot");
    let backend = Backend::connect(db.clone(), "unused")
        .expect("build backend")
        .with_redis(redis.clone());
    api.with_scheduler_arches(vec![arch("riscv64"), arch("i586"), arch("riscv64")])
        .with_workers(Arc::new(Workers(snapshot)))
        .with_worker_components(Arc::new(backend))
}

pub fn expected() -> Value {
    json!([
        {
            "arch": "aarch64", "scheduler_state": "running", "readiness": "no_workers",
            "workers": {"online": 1, "available": 0, "building": 0, "offline": 0},
        },
        {
            "arch": "armv7l", "scheduler_state": "booting", "readiness": "ready",
            "workers": {"online": 1, "available": 1, "building": 0, "offline": 0},
        },
        {
            "arch": "i586", "scheduler_state": "running", "readiness": "ready",
            "workers": {"online": 1, "available": 0, "building": 1, "offline": 0},
        },
        {
            "arch": "ppc64le", "scheduler_state": "running", "readiness": "unknown",
            "workers": {"online": null, "available": null, "building": 0, "offline": null},
        },
        {
            "arch": "riscv64", "scheduler_state": "dead", "readiness": "offline",
            "workers": {"online": 0, "available": 0, "building": 0, "offline": 0},
        },
        {
            "arch": "s390x", "scheduler_state": "missing", "readiness": "no_scheduler",
            "workers": {"online": 0, "available": 0, "building": 0, "offline": 1},
        },
        {
            "arch": "x86_64", "scheduler_state": "running", "readiness": "no_workers",
            "workers": {"online": 1, "available": 0, "building": 0, "offline": 1},
        },
    ])
}

async fn register_component_worker(db: &Db, hello: &WorkerHello) -> i64 {
    let mut tx = db.pool().begin().await.expect("begin worker registration");
    PgWorkers
        .register(&mut tx, hello, "readiness-fixture")
        .await
        .expect("register fixture worker");
    let generation = next_component_registration(&mut tx, &hello.worker_id)
        .await
        .expect("record component registration generation");
    tx.commit().await.expect("commit worker registration");
    generation
}

struct ReconnectingWorkerStatus {
    db: Db,
    reconnect: WorkerHello,
    reconnected: OnceCell<()>,
    stale_snapshot: WorkerStatus,
}

impl WorkerStatusReads for ReconnectingWorkerStatus {
    fn worker_status(&self) -> BoxFuture<'_, Result<WorkerStatus, BuildReadError>> {
        Box::pin(async {
            self.reconnected
                .get_or_init(|| async {
                    // Commit the changed capabilities while the old idle snapshot is in flight.
                    // The new registration has not published a heartbeat.
                    register_component_worker(&self.db, &self.reconnect).await;
                })
                .await;
            Ok(self.stale_snapshot.clone())
        })
    }
}

pub async fn configure_reconnect(api: Api, db: &Db, redis: &Redis) -> Api {
    let mut reconnect = worker_hello("reconnecting", "x86_64", &["x86_64"]);
    let stable = worker_hello("stable", "aarch64", &["aarch64"]);
    let generation = register_component_worker(db, &reconnect).await;
    publish_worker_heartbeat(redis, &reconnect.worker_id, generation).await;
    let mut tx = db.pool().begin().await.expect("begin worker registration");
    PgWorkers
        .register(&mut tx, &stable, "readiness-fixture")
        .await
        .expect("register stable legacy worker");
    tx.commit().await.expect("commit stable worker");
    for target in ["i586", "aarch64"] {
        publish_scheduler(redis, target, "running", DaemonState::Running).await;
    }
    let stale_snapshot = xml::from_str(
        r#"<workerstatus>
            <idle workerid="reconnecting" hostarch="x86_64"/>
            <idle workerid="stable" hostarch="aarch64"/>
        </workerstatus>"#,
    )
    .expect("fixture worker snapshot");
    reconnect.build_arches = vec![arch("i586")];
    // With only idle evidence, an unfenced reader could attribute the old
    // worker's availability to the new target.
    api.with_workers(Arc::new(ReconnectingWorkerStatus {
        db: db.clone(),
        reconnect,
        reconnected: OnceCell::new(),
        stale_snapshot,
    }))
}

pub fn assert_reconnect_readiness(response: &Value) {
    let rows = response["architecture_readiness"]
        .as_array()
        .expect("architecture readiness rows");
    let row = |target: &str| {
        rows.iter()
            .find(|row| row["arch"] == target)
            .unwrap_or_else(|| panic!("missing readiness for {target}"))
    };
    assert_eq!(
        row("i586"),
        &json!({
            "arch": "i586", "scheduler_state": "running", "readiness": "unknown",
            "workers": {"online": null, "available": null, "building": 0, "offline": null},
        })
    );
    assert_eq!(
        row("aarch64"),
        &json!({
            "arch": "aarch64", "scheduler_state": "running", "readiness": "ready",
            "workers": {"online": 1, "available": 1, "building": 0, "offline": 0},
        })
    );
}
