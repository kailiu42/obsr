#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::scm::credentials::{GrantTarget, PgScmCredentials};
use obsr_db::testing::TestDb;
use obsr_db::yocto::domains::{
    DomainError, ancestors, create_domain, delete, domain_by_name, list, set_parent, set_quota,
};
use obsr_db::yocto::projects;
use obsr_model::events::{Event, EventPayload, ProjectChange, ProjectChangedV1};
use obsr_model::scm::CredentialScope;
use obsr_model::types::ProjectName;
use obsr_model::yocto::YoctoRole;
use sqlx::{PgConnection, PgPool, PgTransaction};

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

    assert!(matches!(
        create_domain(&mut conn, "zero-quota", Some(0)).await,
        Err(DomainError::InvalidQuota)
    ));
    assert!(matches!(
        create_domain(&mut conn, "root", None).await,
        Err(DomainError::NameExists)
    ));
    assert!(matches!(
        delete(&mut conn, branch.id).await,
        Err(DomainError::InUse)
    ));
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
async fn administration_lists_direct_project_counts_and_preserves_project_references() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin domain setup");
    seed_default_shards(&mut tx).await;
    let parent = create_domain(&mut tx, "parent", None)
        .await
        .expect("register parent");
    let child = create_domain(&mut tx, "child", None)
        .await
        .expect("register child");
    let empty = create_domain(&mut tx, "empty", None)
        .await
        .expect("register empty domain");
    set_parent(&mut tx, child.id, Some(parent.id))
        .await
        .expect("assign parent");
    for (name, domain, archived) in [("Live", child.id, false), ("Archived", parent.id, true)] {
        let project = PgProjects
            .create(&mut tx, &name.parse().expect("valid project name"))
            .await
            .expect("create project")
            .id;
        projects::install_role(&mut tx, project, YoctoRole::Layer)
            .await
            .expect("install layer role");
        projects::set_domain(&mut tx, project, Some(domain))
            .await
            .expect("assign project to domain");
        if archived {
            PgProjects
                .soft_delete(&mut tx, project)
                .await
                .expect("archive project");
        }
    }
    let credential_name = "empty-domain-token".parse().expect("valid credential name");
    let scope = CredentialScope::new("git.example.org", 443, "/repos").expect("valid scope");
    let credential = PgScmCredentials
        .register_credential(&mut tx, &credential_name, &scope)
        .await
        .expect("register credential");
    PgScmCredentials
        .grant_credential(&mut tx, credential, GrantTarget::Domain(empty.id))
        .await
        .expect("grant credential to empty domain");
    tx.commit().await.expect("commit setup");

    let mut conn = pool.acquire().await.expect("acquire admin connection");
    set_quota(&mut conn, child.id, Some(8192))
        .await
        .expect("set explicit quota");
    assert!(matches!(
        set_quota(&mut conn, child.id, Some(0)).await,
        Err(DomainError::InvalidQuota)
    ));
    let summaries = list(&mut conn).await.expect("list domains");
    let details: Vec<_> = summaries
        .iter()
        .map(|row| {
            (
                row.domain.name.as_str(),
                row.domain.quota_bytes,
                row.parent_name.as_deref(),
                row.active_project_count,
                row.archived_project_count,
            )
        })
        .collect();
    assert_eq!(
        details,
        [
            ("child", Some(8192), Some("parent"), 1, 0),
            ("empty", None, None, 0, 0),
            ("parent", None, None, 0, 1),
        ]
    );
    assert!(matches!(
        delete(&mut conn, child.id).await,
        Err(DomainError::InUse)
    ));
    set_quota(&mut conn, child.id, None)
        .await
        .expect("clear explicit quota");
    assert_eq!(
        domain_by_name(&mut conn, "child")
            .await
            .expect("load child")
            .expect("child still exists")
            .quota_bytes,
        None
    );
    delete(&mut conn, empty.id)
        .await
        .expect("delete domain with grants but no projects");
    let credentials = PgScmCredentials
        .list(&mut conn)
        .await
        .expect("list credentials after domain deletion");
    assert_eq!(credentials[0].credential.id, credential);
    assert!(credentials[0].domain_grants.is_empty());
    let grant_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT FROM scm_credential_grants WHERE domain_id = $1)")
            .bind(empty.id)
            .fetch_one(&mut *conn)
            .await
            .expect("check that the domain grant was deleted");
    assert!(!grant_exists);
    assert!(matches!(
        delete(&mut conn, empty.id).await,
        Err(DomainError::NotFound)
    ));
    drop(conn);

    let mut tx = pool.begin().await.expect("begin detach");
    set_parent(&mut tx, child.id, None)
        .await
        .expect("remove child reference");
    tx.commit().await.expect("commit detach");
    let mut conn = pool.acquire().await.expect("acquire admin connection");
    assert!(matches!(
        delete(&mut conn, parent.id).await,
        Err(DomainError::InUse)
    ));
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn role_and_domain_changes_append_transactional_project_metadata_events() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut setup = pool.begin().await.expect("begin project setup");
    seed_default_shards(&mut setup).await;
    let name: ProjectName = "Composition".parse().expect("valid project name");
    let project = PgProjects
        .create(&mut setup, &name)
        .await
        .expect("create project")
        .id;
    let domain = domain_id(&mut setup, "trusted").await;
    setup.commit().await.expect("commit project setup");

    let mut tx = pool.begin().await.expect("begin rolled-back settings edit");
    projects::install_role(&mut tx, project, YoctoRole::Composition)
        .await
        .expect("install role");
    projects::set_domain(&mut tx, project, Some(domain))
        .await
        .expect("assign domain");
    let mut observer = pool.acquire().await.expect("acquire outbox observer");
    assert!(project_events(&mut observer).await.is_empty());
    tx.rollback()
        .await
        .expect("roll back role and domain edits");
    assert!(project_events(&mut observer).await.is_empty());
    assert!(
        projects::by_project(&mut observer, project)
            .await
            .expect("read rolled-back settings")
            .is_none()
    );

    let event = Event::ProjectChangedV1(ProjectChangedV1::new(name, ProjectChange::Meta));
    let expected = [event.clone(), event.clone(), event];
    let mut tx = pool.begin().await.expect("begin role installation");
    let installed = projects::install_role(&mut tx, project, YoctoRole::Composition)
        .await
        .expect("install role");
    assert_eq!(
        projects::install_role(&mut tx, project, YoctoRole::Composition)
            .await
            .expect("repeat installation"),
        installed
    );
    assert_eq!(
        projects::set_domain(&mut tx, project, None)
            .await
            .expect("clear an unassigned domain"),
        installed
    );
    tx.commit().await.expect("commit role installation");
    assert_eq!(project_events(&mut observer).await, expected[..1]);

    let mut tx = pool.begin().await.expect("begin domain assignment");
    let assigned = projects::set_domain(&mut tx, project, Some(domain))
        .await
        .expect("assign a domain");
    assert_eq!(assigned.domain_id, Some(domain));
    assert_eq!(
        projects::set_domain(&mut tx, project, Some(domain))
            .await
            .expect("repeat an existing assignment"),
        assigned
    );
    tx.commit().await.expect("commit domain assignment");
    assert_eq!(project_events(&mut observer).await, expected[..2]);

    let mut tx = pool.begin().await.expect("begin domain clear");
    assert_eq!(
        projects::set_domain(&mut tx, project, None)
            .await
            .expect("clear domain")
            .domain_id,
        None
    );
    tx.commit().await.expect("commit domain clear");
    assert_eq!(project_events(&mut observer).await, expected);
    drop(observer);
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

async fn seed_default_shards(conn: &mut PgConnection) {
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(conn)
    .await
    .expect("seed default shards");
}

async fn domain_id(tx: &mut PgTransaction<'_>, name: &str) -> i64 {
    create_domain(tx, name, None)
        .await
        .expect("register fixture domain")
        .id
}

async fn project_events(conn: &mut PgConnection) -> Vec<Event> {
    let rows: Vec<(i16, serde_json::Value)> =
        sqlx::query_as("SELECT version, payload FROM events WHERE kind = $1 ORDER BY id")
            .bind(ProjectChangedV1::TYPE)
            .fetch_all(conn)
            .await
            .expect("read project events");
    rows.into_iter()
        .map(|(version, payload)| {
            Event::decode(
                ProjectChangedV1::TYPE,
                u16::try_from(version).expect("valid event version"),
                payload,
            )
            .expect("decode project event")
        })
        .collect()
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
