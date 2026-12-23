#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::build::BuildError;
use obsr_db::build::workers::{
    PgWorkers, WorkerAvailability, WorkerHardware, WorkerHello, WorkerLinux, WorkerRepository,
};
use obsr_db::testing::TestDb;
use obsr_model::types::{ExecutionClass, ResourceVector};
use sqlx::{PgConnection, PgPool};
use tokio::time::{sleep, timeout};

const OWNER: &str = "principal:worker-pool";

fn hello(worker_id: &str) -> WorkerHello {
    WorkerHello {
        worker_id: worker_id.to_owned(),
        pool: "default".to_owned(),
        host_arch: "x86_64".parse().expect("valid architecture"),
        build_arches: vec!["i586".parse().expect("valid architecture")],
        hardware: Some(WorkerHardware {
            processors: 8,
            memory: 16 << 30,
            ..WorkerHardware::default()
        }),
        sandbox: "kvm".to_owned(),
        host_labels: vec!["fast".to_owned()],
        linux: None,
        worker_version: "1.0".to_owned(),
        protocol_revision: 1,
        slots: 2,
        capacity: None,
        execution_class: None,
        capabilities: Default::default(),
    }
}

async fn pid(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .expect("read transaction backend ID")
}

async fn xmin(conn: &mut PgConnection, worker_id: &str) -> String {
    sqlx::query_scalar("SELECT xmin::text FROM workers WHERE worker_id = $1")
        .bind(worker_id)
        .fetch_one(conn)
        .await
        .expect("read worker tuple version")
}

async fn wait_for_blocker(pool: &PgPool, blocker: i32, blocked: i32) {
    timeout(Duration::from_secs(5), async {
        while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
            .bind(blocker)
            .bind(blocked)
            .fetch_one(pool)
            .await
            .expect("inspect registration lock wait")
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("contender must wait for the first writer's transaction");
}

#[tokio::test]
async fn concurrent_first_hello_binds_identity_without_rewriting_or_rebinding() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    for (id, subject) in [("builder:1", OWNER), ("builder/2", "principal:other")] {
        let original = hello(id);
        let mut first = pool.begin().await.expect("begin first registration");
        assert!(
            PgWorkers
                .register(&mut first, &original, OWNER)
                .await
                .expect("bind owner")
        );
        let initial_xmin = xmin(&mut first, id).await;
        let blocker = pid(&mut first).await;
        let mut contender = pool.begin().await.expect("begin competing registration");
        let blocked = pid(&mut contender).await;
        let (result, ()) = tokio::join!(
            PgWorkers.register(&mut contender, &original, subject),
            async {
                wait_for_blocker(pool, blocker, blocked).await;
                first.commit().await.expect("commit first registration");
            }
        );
        if subject == OWNER {
            assert!(!result.expect("identical hello from this owner is accepted"));
        } else {
            assert!(matches!(result, Err(BuildError::Conflict)));
        }
        contender
            .commit()
            .await
            .expect("finish competing transaction");

        let mut conn = pool.acquire().await.expect("acquire read connection");
        assert_eq!(xmin(&mut conn, id).await, initial_xmin);
        let stored = PgWorkers
            .get(&mut conn, id)
            .await
            .expect("load worker")
            .expect("worker exists");
        assert_eq!(stored.auth_subject, OWNER);
        assert_eq!(stored.hello, original);
    }
    test.close().await;
}

#[tokio::test]
async fn updated_hello_preserves_admin_disable_and_first_seen() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let mut hello = hello("builder:1");
    let mut tx = pool.begin().await.expect("begin initial registration");
    PgWorkers
        .register(&mut tx, &hello, OWNER)
        .await
        .expect("register worker");
    tx.commit().await.expect("commit the registration");
    let mut conn = pool.acquire().await.expect("acquire read connection");
    let initial = PgWorkers
        .get(&mut conn, &hello.worker_id)
        .await
        .expect("get worker")
        .expect("worker exists");

    let mut tx = pool.begin().await.expect("begin administrative disable");
    let availability = WorkerAvailability::Disabled {
        reason: Some("hardware repair"),
    };
    assert!(
        PgWorkers
            .set_disabled(&mut tx, &hello.worker_id, availability)
            .await
            .expect("disable worker")
    );
    tx.commit().await.expect("commit administrative disable");
    let disabled = PgWorkers
        .get(&mut conn, &hello.worker_id)
        .await
        .expect("read disabled worker")
        .expect("worker exists");
    assert!(disabled.disabled_at.is_some());
    assert_eq!(disabled.registered_at, initial.registered_at);
    assert_eq!(disabled.disabled_reason.as_deref(), Some("hardware repair"));

    hello.slots = 3;
    hello.linux = Some(WorkerLinux {
        version: "6.12.0".to_owned(),
        flavor: "default".to_owned(),
    });
    let mut tx = pool
        .begin()
        .await
        .expect("begin unauthorized capability update");
    assert!(matches!(
        PgWorkers.register(&mut tx, &hello, "principal:other").await,
        Err(BuildError::Conflict)
    ));
    tx.rollback()
        .await
        .expect("roll back unbound capability update");
    let mut tx = pool.begin().await.expect("begin capability update");
    assert!(
        PgWorkers
            .register(&mut tx, &hello, OWNER)
            .await
            .expect("update capabilities")
    );
    tx.commit().await.expect("commit capability update");
    let updated = PgWorkers
        .list(&mut conn)
        .await
        .expect("list workers")
        .pop()
        .expect("worker exists");
    assert_eq!(updated.hello, hello);
    assert_eq!(updated.first_seen_at, initial.first_seen_at);
    assert_eq!(updated.disabled_at, disabled.disabled_at);
    assert_eq!(updated.disabled_reason, disabled.disabled_reason);

    let mut tx = pool.begin().await.expect("begin administrative enable");
    assert!(
        PgWorkers
            .set_disabled(&mut tx, &hello.worker_id, WorkerAvailability::Enabled)
            .await
            .expect("enable worker")
    );
    tx.commit().await.expect("commit administrative enable");
    let enabled = PgWorkers
        .get(&mut conn, &hello.worker_id)
        .await
        .expect("get enabled worker")
        .expect("worker exists");
    assert_eq!(enabled.disabled_at, None);
    assert_eq!(enabled.disabled_reason, None);
    assert_eq!(enabled.registered_at, updated.registered_at);
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn legacy_hello_clears_previously_advertised_resources() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let legacy = hello("builder:resources");
    let modern = WorkerHello {
        protocol_revision: 2,
        capacity: Some(ResourceVector {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        }),
        execution_class: Some(ExecutionClass::Kvm),
        capabilities: ["virtiofs".to_owned()].into(),
        ..legacy.clone()
    };
    let mut tx = pool.begin().await.expect("begin modern registration");
    assert!(
        PgWorkers
            .register(&mut tx, &modern, OWNER)
            .await
            .expect("register worker resources")
    );
    let stored = PgWorkers
        .get(&mut tx, &legacy.worker_id)
        .await
        .expect("read modern registration")
        .expect("worker exists");
    assert_eq!(stored.hello, modern);
    tx.commit().await.expect("commit modern registration");

    let mut tx = pool.begin().await.expect("begin legacy registration");
    assert!(
        PgWorkers
            .register(&mut tx, &legacy, OWNER)
            .await
            .expect("register legacy worker")
    );
    let stored = PgWorkers
        .list(&mut tx)
        .await
        .expect("list workers")
        .pop()
        .expect("worker exists");
    assert_eq!(stored.hello, legacy);
    tx.commit().await.expect("commit legacy registration");
    test.close().await;
}

#[tokio::test]
async fn equivalent_capability_sets_do_not_rewrite_the_registration() {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    let mut worker = hello("builder:capabilities");
    worker.protocol_revision = 2;
    worker.capabilities = ["virtiofs", "vhost"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut tx = pool.begin().await.expect("begin initial registration");
    assert!(
        PgWorkers
            .register(&mut tx, &worker, OWNER)
            .await
            .expect("register worker")
    );
    let initial_xmin = xmin(&mut tx, &worker.worker_id).await;
    tx.commit().await.expect("commit initial registration");

    worker.capabilities = ["vhost", "virtiofs", "vhost"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut tx = pool.begin().await.expect("begin equivalent registration");
    assert!(
        !PgWorkers
            .register(&mut tx, &worker, OWNER)
            .await
            .expect("register equivalent capabilities")
    );
    assert_eq!(xmin(&mut tx, &worker.worker_id).await, initial_xmin);
    tx.commit().await.expect("commit equivalent registration");
    test.close().await;
}

#[tokio::test]
async fn changing_only_one_resource_field_updates_the_registration() {
    let test = TestDb::start().await;
    let mut tx = test.db().pool().begin().await.expect("begin registration");
    let mut worker = hello("builder:resource-changes");
    worker.protocol_revision = 2;
    PgWorkers
        .register(&mut tx, &worker, OWNER)
        .await
        .expect("register worker");

    let with_capacity = WorkerHello {
        capacity: Some(ResourceVector {
            cpu_millis: 8_000,
            memory_bytes: 16 << 30,
            disk_bytes: 64 << 30,
        }),
        ..worker
    };
    let with_class = WorkerHello {
        execution_class: Some(ExecutionClass::Kvm),
        ..with_capacity.clone()
    };
    let with_capabilities = WorkerHello {
        capabilities: ["virtiofs".to_owned()].into(),
        ..with_class.clone()
    };
    for updated in [with_capacity, with_class, with_capabilities] {
        assert!(
            PgWorkers
                .register(&mut tx, &updated, OWNER)
                .await
                .expect("update worker resources"),
            "worker should change to {updated:?}"
        );
        let stored = PgWorkers
            .get(&mut tx, &updated.worker_id)
            .await
            .expect("read updated worker")
            .expect("worker exists");
        assert_eq!(stored.hello, updated);
    }
    tx.commit().await.expect("commit resource changes");
    test.close().await;
}

#[tokio::test]
async fn unknown_stored_execution_class_does_not_hide_the_worker() {
    let test = TestDb::start().await;
    let mut tx = test.db().pool().begin().await.expect("begin registration");
    let mut worker = hello("builder:future-class");
    worker.protocol_revision = 2;
    PgWorkers
        .register(&mut tx, &worker, OWNER)
        .await
        .expect("register worker");
    sqlx::query("UPDATE workers SET execution_class = 'future-class' WHERE worker_id = $1")
        .bind(&worker.worker_id)
        .execute(&mut *tx)
        .await
        .expect("store a future execution class");
    let stored = PgWorkers
        .get(&mut tx, &worker.worker_id)
        .await
        .expect("read worker with a future execution class")
        .expect("worker exists");
    assert_eq!(stored.hello, worker);
    tx.commit().await.expect("commit registration");
    test.close().await;
}

#[tokio::test]
async fn worker_writes_reject_nul_without_aborting_the_transaction() {
    let test = TestDb::start().await;
    let mut tx = test.db().pool().begin().await.expect("begin worker writes");
    let worker_id = "builder:1";
    let original = hello(worker_id);
    let nul = "bad\0value";
    let invalid_hellos = [
        WorkerHello {
            worker_id: nul.to_owned(),
            ..hello(worker_id)
        },
        WorkerHello {
            pool: nul.to_owned(),
            ..hello(worker_id)
        },
        WorkerHello {
            sandbox: nul.to_owned(),
            ..hello(worker_id)
        },
        WorkerHello {
            worker_version: nul.to_owned(),
            ..hello(worker_id)
        },
        WorkerHello {
            host_labels: vec!["fast".to_owned(), nul.to_owned()],
            ..hello(worker_id)
        },
        WorkerHello {
            protocol_revision: 2,
            capabilities: ["virtiofs".to_owned(), nul.to_owned()].into(),
            ..hello(worker_id)
        },
        WorkerHello {
            hardware: Some(WorkerHardware {
                cpu_flags: vec!["avx".to_owned(), nul.to_owned()],
                ..WorkerHardware::default()
            }),
            ..hello(worker_id)
        },
        WorkerHello {
            linux: Some(WorkerLinux {
                version: nul.to_owned(),
                flavor: "default".to_owned(),
            }),
            ..hello(worker_id)
        },
        WorkerHello {
            linux: Some(WorkerLinux {
                version: "6.12.0".to_owned(),
                flavor: nul.to_owned(),
            }),
            ..hello(worker_id)
        },
    ];
    for invalid in invalid_hellos {
        assert!(
            matches!(
                PgWorkers.register(&mut tx, &invalid, OWNER).await,
                Err(BuildError::InvalidInput)
            ),
            "expected invalid input for {invalid:?}"
        );
    }
    assert!(matches!(
        PgWorkers.register(&mut tx, &original, nul).await,
        Err(BuildError::InvalidInput)
    ));
    assert!(
        PgWorkers
            .register(&mut tx, &original, OWNER)
            .await
            .expect("register worker after invalid attempts")
    );

    assert!(matches!(
        PgWorkers
            .set_disabled(
                &mut tx,
                worker_id,
                WorkerAvailability::Disabled { reason: Some(nul) },
            )
            .await,
        Err(BuildError::InvalidInput)
    ));
    assert!(matches!(
        PgWorkers
            .set_disabled(&mut tx, "builder:1\0", WorkerAvailability::Enabled)
            .await,
        Err(BuildError::InvalidInput)
    ));
    let stored = PgWorkers
        .get(&mut tx, worker_id)
        .await
        .expect("read worker after invalid writes")
        .expect("worker exists");
    assert_eq!(stored.hello, original);
    assert_eq!(stored.disabled_at, None);
    assert_eq!(stored.disabled_reason, None);
    tx.commit().await.expect("commit valid worker registration");
    test.close().await;
}
