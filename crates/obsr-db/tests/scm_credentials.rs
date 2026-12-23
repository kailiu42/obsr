#![cfg(feature = "testing")]

use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::scm::credentials::{CredentialError, GrantTarget, PgScmCredentials};
use obsr_db::testing::TestDb;
use obsr_db::yocto::domains::{create_domain, set_parent};
use obsr_model::scm::{CredentialName, CredentialScope, ScmUrl};
use sqlx::PgConnection;

#[tokio::test]
async fn credential_grants_are_exact_and_never_cross_project_and_domain_scopes() {
    let fixture = fixture().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin credential fixture");
    let project = PgProjects
        .create(&mut tx, &"Project".parse().expect("valid project name"))
        .await
        .expect("create project")
        .id;
    let other = PgProjects
        .create(&mut tx, &"Other".parse().expect("valid project name"))
        .await
        .expect("create sibling project")
        .id;
    let parent = create_domain(&mut tx, "parent", None)
        .await
        .expect("create parent domain")
        .id;
    let child = create_domain(&mut tx, "child", None)
        .await
        .expect("create child domain")
        .id;
    set_parent(&mut tx, child, Some(parent))
        .await
        .expect("set child domain's parent");

    let (project_credential, project_name) = register(&mut tx, "project-token", "/repos").await;
    let (domain_credential, domain_name) = register(&mut tx, "domain-token", "/repos/team").await;
    let url = url("https://git.example.org/repos/team/repo.git");
    assert_eq!(
        PgScmCredentials
            .for_project(&mut tx, project, &url)
            .await
            .expect("resolve with registered but ungranted credentials"),
        None
    );

    PgScmCredentials
        .grant_credential(&mut tx, domain_credential, GrantTarget::Domain(parent))
        .await
        .expect("grant to parent domain");
    assert_eq!(
        PgScmCredentials
            .for_project(&mut tx, parent, &url)
            .await
            .expect("domain ID must not authorize use as a project ID"),
        None
    );
    assert_eq!(
        PgScmCredentials
            .for_domain(&mut tx, child, &url)
            .await
            .expect("child domain lookup"),
        None
    );

    PgScmCredentials
        .grant_credential(&mut tx, project_credential, GrantTarget::Project(project))
        .await
        .expect("grant to project");
    assert_eq!(
        PgScmCredentials
            .for_project(&mut tx, project, &url)
            .await
            .expect("resolve exact project grant"),
        Some(project_name)
    );
    assert_eq!(
        PgScmCredentials
            .for_project(&mut tx, other, &url)
            .await
            .expect("lookup from a different project"),
        None
    );
    assert_eq!(
        PgScmCredentials
            .for_domain(&mut tx, parent, &url)
            .await
            .expect("resolve exact domain grant"),
        Some(domain_name)
    );
    let project_only_path = self::url("https://git.example.org/repos/lone.git");
    assert_eq!(
        PgScmCredentials
            .for_domain(&mut tx, project, &project_only_path)
            .await
            .expect("project ID must not authorize use as a domain ID"),
        None
    );

    PgProjects
        .soft_delete(&mut tx, project)
        .await
        .expect("archive the granted project");
    assert_eq!(
        PgScmCredentials
            .for_project(&mut tx, project, &url)
            .await
            .expect("look up archived project's grant"),
        None
    );
    tx.commit().await.expect("commit fixture");
    fixture.close().await;
}

#[tokio::test]
async fn credential_administration_lists_visible_grants_and_revokes_future_selection_on_delete() {
    let fixture = fixture().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin credential fixture");
    let mut projects = Vec::new();
    for name in ["Zulu", "Alpha", "Archived"] {
        let project = PgProjects
            .create(&mut tx, &name.parse().expect("valid project name"))
            .await
            .expect("create project");
        projects.push(project.id);
    }
    let zulu = create_domain(&mut tx, "zulu", None)
        .await
        .expect("create zulu domain");
    let alpha = create_domain(&mut tx, "alpha", None)
        .await
        .expect("create alpha domain");
    let (granted, name) = register(&mut tx, "zulu-token", "/repos/team").await;
    let (ungranted, _) = register(&mut tx, "alpha-token", "/repos").await;
    let (archived_only, _) = register(&mut tx, "archived-token", "/repos").await;
    for target in [
        GrantTarget::Project(projects[0]),
        GrantTarget::Domain(zulu.id),
        GrantTarget::Project(projects[1]),
        GrantTarget::Domain(alpha.id),
        GrantTarget::Project(projects[2]),
    ] {
        PgScmCredentials
            .grant_credential(&mut tx, granted, target)
            .await
            .expect("grant credential");
    }
    PgScmCredentials
        .grant_credential(&mut tx, archived_only, GrantTarget::Project(projects[2]))
        .await
        .expect("grant credential to project before archiving");
    PgProjects
        .soft_delete(&mut tx, projects[2])
        .await
        .expect("archive granted project");
    tx.commit().await.expect("commit credential setup");

    let mut conn = pool.acquire().await.expect("acquire admin connection");
    let scope = CredentialScope::new("git.example.org", 443, "/other").expect("valid scope");
    assert!(matches!(
        PgScmCredentials
            .register_credential(&mut conn, &name, &scope)
            .await,
        Err(CredentialError::NameExists)
    ));
    let credentials = PgScmCredentials
        .list(&mut conn)
        .await
        .expect("list credentials");
    let names: Vec<_> = credentials
        .iter()
        .map(|entry| entry.credential.name.as_str())
        .collect();
    assert_eq!(names, ["alpha-token", "archived-token", "zulu-token"]);
    for (entry, id) in [
        (&credentials[0], ungranted),
        (&credentials[1], archived_only),
    ] {
        assert_eq!(entry.credential.id, id);
        assert!(entry.project_grants.is_empty());
        assert!(entry.domain_grants.is_empty());
    }
    assert_eq!(credentials[2].credential.scope.path_prefix(), "/repos/team");
    assert_eq!(credentials[2].project_grants, ["Alpha", "Zulu"]);
    assert_eq!(credentials[2].domain_grants, ["alpha", "zulu"]);

    let url = url("https://git.example.org/repos/team/repo.git");
    let selected = PgScmCredentials
        .for_project(&mut conn, projects[0], &url)
        .await
        .expect("resolve project credential");
    assert_eq!(selected.as_ref(), Some(&name));
    assert_eq!(
        PgScmCredentials
            .for_domain(&mut conn, zulu.id, &url)
            .await
            .expect("resolve domain credential"),
        selected
    );

    assert!(
        PgScmCredentials
            .delete_credential(&mut conn, granted)
            .await
            .expect("delete credential and its grants")
    );
    assert!(
        !PgScmCredentials
            .delete_credential(&mut conn, granted)
            .await
            .expect("detect deleted credential")
    );
    let grant_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM scm_credential_grants WHERE credential_id = $1)",
    )
    .bind(granted)
    .fetch_one(&mut *conn)
    .await
    .expect("check that all grants were deleted");
    assert!(!grant_exists);
    assert_eq!(
        PgScmCredentials
            .for_project(&mut conn, projects[0], &url)
            .await
            .expect("resolve project after deletion"),
        None
    );
    assert_eq!(
        PgScmCredentials
            .for_domain(&mut conn, zulu.id, &url)
            .await
            .expect("resolve domain after deletion"),
        None
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn scope_matching_prefers_longest_boundary_prefix_then_name_and_honors_revocation() {
    let fixture = TestDb::start().await;
    let mut tx = fixture
        .db()
        .pool()
        .begin()
        .await
        .expect("begin credential fixture");
    let domain = create_domain(&mut tx, "test", None)
        .await
        .expect("create target domain")
        .id;
    let target = GrantTarget::Domain(domain);
    let (broad_id, broad) = register(&mut tx, "broad", "/repos").await;
    // Insert the lexically later credential first so row ID cannot break ties.
    let (zulu_id, zulu) = register(&mut tx, "zulu-narrow", "/repos/team").await;
    let (alpha_id, alpha) = register(&mut tx, "alpha-narrow", "/repos/team").await;
    for id in [broad_id, zulu_id, alpha_id, alpha_id] {
        PgScmCredentials
            .grant_credential(&mut tx, id, target)
            .await
            .expect("grant scope to domain");
    }

    let resolved = PgScmCredentials
        .by_name(&mut tx, &alpha)
        .await
        .expect("read credential metadata")
        .expect("find registered credential");
    assert_eq!(resolved.id, alpha_id);
    assert_eq!(resolved.scope.path_prefix(), "/repos/team");

    for (url, expected) in [
        ("https://git.example.org/repos/team", Some(&alpha)),
        ("https://git.example.org/repos/team/repo.git", Some(&alpha)),
        ("https://git.example.org/repos/teammate.git", Some(&broad)),
        ("https://git.example.org/repository/repo.git", None),
        ("https://git.example.org:444/repos/team/repo.git", None),
        ("https://other.example.org/repos/team/repo.git", None),
    ] {
        assert_eq!(
            PgScmCredentials
                .for_domain(&mut tx, domain, &self::url(url))
                .await
                .expect("resolve domain credential")
                .as_ref(),
            expected,
            "{url}"
        );
    }

    let url = url("https://git.example.org/repos/team/repo.git");
    for (id, expected) in [
        (alpha_id, Some(zulu)),
        (zulu_id, Some(broad)),
        (broad_id, None),
    ] {
        PgScmCredentials
            .revoke_credential(&mut tx, id, target)
            .await
            .expect("revoke one domain grant");
        assert_eq!(
            PgScmCredentials
                .for_domain(&mut tx, domain, &url)
                .await
                .expect("resolve with one fewer grant"),
            expected
        );
    }
    tx.commit().await.expect("commit fixture");
    fixture.close().await;
}

#[tokio::test]
async fn malformed_stored_scope_is_an_error_not_anonymous_access_or_a_fallback_grant() {
    let fixture = TestDb::start().await;
    let mut tx = fixture
        .db()
        .pool()
        .begin()
        .await
        .expect("begin credential fixture");
    let domain = create_domain(&mut tx, "test", None)
        .await
        .expect("create target domain")
        .id;
    let (broken, _) = register(&mut tx, "broken", "/repos/team").await;
    let (other, _) = register(&mut tx, "other", "/repos").await;
    for id in [broken, other] {
        PgScmCredentials
            .grant_credential(&mut tx, id, GrantTarget::Domain(domain))
            .await
            .expect("grant credential to domain");
    }

    sqlx::query("UPDATE scm_credentials SET path_prefix = '/repos/../other' WHERE id = $1")
        .bind(broken)
        .execute(&mut *tx)
        .await
        .expect("inject invalid credential path metadata");
    assert!(matches!(
        PgScmCredentials
            .for_domain(
                &mut tx,
                domain,
                &url("https://git.example.org/repos/team/repo.git"),
            )
            .await,
        Err(CredentialError::InvalidStoredValue(_))
    ));
    tx.rollback().await.expect("discard corrupted fixture");
    fixture.close().await;
}

fn url(value: &str) -> ScmUrl {
    ScmUrl::parse(value).expect("valid fixture URL")
}

async fn register(conn: &mut PgConnection, name: &str, prefix: &str) -> (i64, CredentialName) {
    let name = name.parse().expect("valid fixture credential name");
    let scope = CredentialScope::new("git.example.org", 443, prefix).expect("valid fixture scope");
    let id = PgScmCredentials
        .register_credential(conn, &name, &scope)
        .await
        .expect("register credential");
    (id, name)
}

async fn fixture() -> TestDb {
    let fixture = TestDb::start().await;
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(fixture.db().pool())
    .await
    .expect("seed default shards");
    fixture
}
