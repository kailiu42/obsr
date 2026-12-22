#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::testing::TestDb;
use obsr_db::yocto::domains::{DomainError, ancestors, create_domain, domain_by_name, set_parent};
use sqlx::{PgPool, PgTransaction};

#[tokio::test]
async fn domains_have_no_default_and_report_ancestors_nearest_first() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin domain setup");
    assert!(
        domain_by_name(&mut tx, "default")
            .await
            .expect("look up unconfigured domain")
            .is_none()
    );

    let root = create_domain(&mut tx, "root", Some(8192))
        .await
        .expect("register root domain");
    let branch = create_domain(&mut tx, "branch", None)
        .await
        .expect("register branch domain");
    let leaf = create_domain(&mut tx, "leaf", Some(1024))
        .await
        .expect("register leaf domain");
    set_parent(&mut tx, branch.id, Some(root.id))
        .await
        .expect("attach branch to root");
    set_parent(&mut tx, leaf.id, Some(branch.id))
        .await
        .expect("attach leaf to branch");
    tx.commit().await.expect("commit hierarchy");

    let mut conn = pool.acquire().await.expect("acquire ancestry reader");
    let actual = ancestors(&mut conn, leaf.id)
        .await
        .expect("read leaf ancestry");
    let reloaded = domain_by_name(&mut conn, "branch")
        .await
        .expect("read branch by name")
        .expect("find registered branch");
    assert_eq!(reloaded.parent_id, Some(root.id));
    assert_eq!(reloaded.quota_bytes, None);
    assert_eq!(root.quota_bytes, Some(8192));
    assert!(
        ancestors(&mut conn, root.id)
            .await
            .expect("read root ancestry")
            .is_empty()
    );
    assert!(matches!(
        ancestors(&mut conn, -1).await,
        Err(DomainError::NotFound)
    ));
    assert_eq!(actual, [reloaded, root]);

    let error = create_domain(&mut conn, "zero-quota", Some(0))
        .await
        .expect_err("registering a zero quota must fail");
    assert!(
        matches!(error, DomainError::Database(sqlx::Error::Database(db))
        if db.constraint() == Some("yocto_domains_quota_ck"))
    );

    let delete = sqlx::query("DELETE FROM yocto_domains WHERE id = $1")
        .bind(branch.id)
        .execute(&mut *conn)
        .await;
    assert_eq!(
        delete
            .expect_err("a referenced parent must not be deleted")
            .as_database_error()
            .and_then(|error| error.constraint()),
        Some("yocto_domains_parent_fk")
    );
    drop(conn);

    let mut tx = pool.begin().await.expect("begin detach");
    set_parent(&mut tx, branch.id, None)
        .await
        .expect("detach branch from root");
    let actual = ancestors(&mut tx, leaf.id)
        .await
        .expect("read detached ancestry");
    assert_eq!(
        actual.iter().map(|domain| domain.id).collect::<Vec<_>>(),
        [branch.id]
    );
    tx.commit().await.expect("commit detach");
    fixture.close().await;
}

#[tokio::test]
async fn domain_parent_edits_reject_self_and_multilevel_cycles() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin domain setup");
    let root = domain_id(&mut tx, "root").await;
    let branch = domain_id(&mut tx, "branch").await;
    let leaf = domain_id(&mut tx, "leaf").await;
    set_parent(&mut tx, branch, Some(root))
        .await
        .expect("attach branch");
    set_parent(&mut tx, leaf, Some(branch))
        .await
        .expect("attach leaf");
    tx.commit().await.expect("commit hierarchy");

    for parent in [root, leaf] {
        let mut tx = pool.begin().await.expect("begin cyclic parent change");
        assert!(matches!(
            set_parent(&mut tx, root, Some(parent)).await,
            Err(DomainError::Cycle)
        ));
        tx.rollback().await.expect("roll back rejected change");
    }

    let mut tx = pool.begin().await.expect("begin snapshot transaction");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .expect("select repeatable read");
    assert!(matches!(
        set_parent(&mut tx, leaf, None).await,
        Err(DomainError::RequiresReadCommitted)
    ));
    tx.rollback().await.expect("roll back snapshot transaction");
    fixture.close().await;
}

#[tokio::test]
async fn concurrent_mutual_parent_changes_cannot_both_commit() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut setup = pool.begin().await.expect("begin domain setup");
    let a = domain_id(&mut setup, "a").await;
    let b = domain_id(&mut setup, "b").await;
    setup.commit().await.expect("commit standalone domains");

    let mut first = pool.begin().await.expect("begin first parent edit");
    let mut second = pool.begin().await.expect("begin concurrent parent edit");
    let holder_pid = backend_pid(&mut first).await;
    let waiter_pid = backend_pid(&mut second).await;
    set_parent(&mut first, a, Some(b))
        .await
        .expect("write the first parent link");

    {
        let opposite = set_parent(&mut second, b, Some(a));
        tokio::pin!(opposite);
        tokio::select! {
            result = &mut opposite => {
                panic!("opposite edit finished before the first commit: {result:?}");
            }
            () = wait_for_blocker(pool, waiter_pid, holder_pid) => {
                first.commit().await.expect("commit the first parent edit");
            }
        }
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(5), opposite)
                .await
                .expect("opposite attempt finishes after the commit"),
            Err(DomainError::Cycle)
        ));
    }
    second.rollback().await.expect("discard the cyclic edit");
    let mut conn = pool.acquire().await.expect("acquire ancestry reader");
    let lineage = ancestors(&mut conn, a)
        .await
        .expect("read committed ancestry");
    assert_eq!(
        lineage.iter().map(|domain| domain.id).collect::<Vec<_>>(),
        [b]
    );
    drop(conn);
    fixture.close().await;
}

async fn domain_id(tx: &mut PgTransaction<'_>, name: &str) -> i64 {
    create_domain(tx, name, None)
        .await
        .expect("register fixture domain")
        .id
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("read backend PID")
}

async fn wait_for_blocker(pool: &PgPool, waiter: i32, holder: i32) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut observer = pool.acquire().await.expect("acquire lock observer");
        loop {
            let blocked = sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
                .bind(holder)
                .bind(waiter)
                .fetch_one(&mut *observer)
                .await
                .expect("inspect concurrent parent edit's blockers");
            if blocked {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("opposite edit waits for the first transaction");
}
