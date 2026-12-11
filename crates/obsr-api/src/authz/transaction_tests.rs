use axum::{body::to_bytes, response::IntoResponse};
use obsr_config::sections::ApiOidcConfig;
use obsr_db::{
    auth::groups::{GroupRepository, PgGroups},
    redis::RedisOptions,
    source::{
        meta::{FlagSpec, GroupSpec, ProjectMetaChildren},
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectMetaSpec, ProjectRepository},
    },
    storage::{NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository},
    testing::{TestDb, TestRedis},
};
use obsr_model::types::{FlagKind, FlagState, LocalRole};
use obsr_oidc::{TokenSource, VerifiedToken};
use serde_json::json;
use tokio::net::TcpListener;

use super::*;
use crate::auth::identity::Identity;

async fn create_package(pool: &PgPool, project: &ProjectName, package: &PackageName) -> i64 {
    let mut tx = pool.begin().await.expect("begin project setup");
    for kind in [ShardKind::Src, ShardKind::Repo] {
        PgStorageShards
            .register_shard(
                &mut tx,
                NewStorageShard {
                    kind,
                    name: "default",
                    internal_url: "http://storage.example.test",
                    external_url: "https://storage.example.test",
                    default: ShardDefault::Promote,
                },
            )
            .await
            .expect("register storage");
    }
    let project = PgProjects
        .create(&mut tx, project)
        .await
        .expect("create project");
    PgPackages
        .create(&mut tx, project.id, package)
        .await
        .expect("create package");
    tx.commit().await.expect("commit project setup");
    project.id
}

fn disable(kind: FlagKind) -> FlagSpec {
    FlagSpec {
        kind,
        state: FlagState::Disable,
        repository: None,
        arch: None,
    }
}

async fn replace_meta(tx: &mut PgTransaction<'_>, id: i64, children: ProjectMetaChildren) {
    PgProjects
        .replace_meta(
            tx,
            id,
            &ProjectMetaSpec {
                children,
                ..ProjectMetaSpec::default()
            },
        )
        .await
        .expect("replace project metadata");
}

async fn source_access(
    authz: &Authz,
    principal: &Principal,
    project: &ProjectName,
    package: &PackageName,
) -> Result<(), Denial> {
    let subject = authz.subject(principal).await.expect("load subject");
    authz
        .package(&subject, project, package)
        .await?
        .source_access()
}

#[tokio::test]
async fn persistent_policy_matches_fallback_and_metadata_commit_rotates_cache() {
    let db = TestDb::start().await;
    let valkey = TestRedis::start().await;
    let pool = db.db().pool();
    let project = "Example:Project".parse().expect("valid project name");
    let package = "sample".parse().expect("valid package name");
    let id = create_package(pool, &project, &package).await;
    let cached = Authz::new(pool.clone(), Some(valkey.redis().clone()));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind unresponsive Redis");
    let endpoint = listener.local_addr().expect("Redis test address");
    let redis = Redis::new(
        format!("redis://{endpoint}/").as_str(),
        RedisOptions {
            command_timeout: Duration::from_millis(25),
            ..RedisOptions::default()
        },
    )
    .expect("configure Redis test client");
    let fallback = Authz::new(pool.clone(), Some(redis));
    let direct = Authz::new(pool.clone(), None);
    let anonymous = Principal::Anonymous;

    assert_eq!(
        source_access(&cached, &anonymous, &project, &package).await,
        Ok(())
    );
    let mut tx = pool.begin().await.expect("begin setting source access");
    replace_meta(
        &mut tx,
        id,
        ProjectMetaChildren {
            flags: vec![disable(FlagKind::SourceAccess)],
            ..ProjectMetaChildren::default()
        },
    )
    .await;
    tx.commit()
        .await
        .expect("commit without publishing invalidation");
    assert_eq!(
        source_access(&cached, &anonymous, &project, &package).await,
        Ok(())
    );
    let denied = source_access(&direct, &anonymous, &project, &package).await;
    assert_eq!(denied, Err(Denial::SourceAccess));
    assert_eq!(
        source_access(&fallback, &anonymous, &project, &package).await,
        denied
    );

    let mut tx = pool.begin().await.expect("begin hiding project");
    replace_meta(
        &mut tx,
        id,
        ProjectMetaChildren {
            flags: vec![disable(FlagKind::Access)],
            ..ProjectMetaChildren::default()
        },
    )
    .await;
    cached
        .commit_and_invalidate(tx)
        .await
        .expect("commit and invalidate");
    let subject = cached.subject(&anonymous).await.expect("anonymous subject");
    let hidden = cached
        .package(&subject, &project, &package)
        .await
        .expect_err("hidden package");
    assert_eq!(hidden, Denial::UnknownProject(project.clone()));
    let mut tx = pool.begin().await.expect("begin removing project");
    PgProjects
        .soft_delete(&mut tx, id)
        .await
        .expect("remove project");
    cached
        .commit_and_invalidate(tx)
        .await
        .expect("commit removal");
    let subject = cached.subject(&anonymous).await.expect("anonymous subject");
    let absent = cached
        .package(&subject, &project, &package)
        .await
        .expect_err("absent project");
    let (hidden, absent) = (hidden.into_response(), absent.into_response());
    assert_eq!(hidden.status(), absent.status());
    assert_eq!(hidden.headers(), absent.headers());
    assert_eq!(
        to_bytes(hidden.into_body(), 4096)
            .await
            .expect("hidden response"),
        to_bytes(absent.into_body(), 4096)
            .await
            .expect("absent response"),
    );
    valkey.close().await;
    db.close().await;
}

#[tokio::test]
async fn identity_sync_immediately_grants_and_revokes_group_source_access() {
    let db = TestDb::start().await;
    let valkey = TestRedis::start().await;
    let pool = db.db().pool();
    let project = "Protected".parse().expect("valid project name");
    let package = "sample".parse().expect("valid package name");
    let id = create_package(pool, &project, &package).await;
    let title = "Readers".parse().expect("group title");
    let mut tx = pool.begin().await.expect("begin group policy setup");
    PgGroups
        .sync_from_idp(&mut tx, &title, None)
        .await
        .expect("create group");
    replace_meta(
        &mut tx,
        id,
        ProjectMetaChildren {
            flags: vec![disable(FlagKind::SourceAccess)],
            groups: vec![GroupSpec {
                title,
                role: LocalRole::Reader,
            }],
            ..ProjectMetaChildren::default()
        },
    )
    .await;
    tx.commit().await.expect("commit policy setup");

    let issuer = "https://idp.example.test";
    let config: ApiOidcConfig = serde_json::from_value(json!({
        "issuer": issuer,
        "audiences": ["obsr-api"],
        "clock_skew": "0s",
        "jwks_cache_ttl": "60s",
    }))
    .expect("valid OIDC configuration");
    let authz = Authz::new(pool.clone(), Some(valkey.redis().clone()));
    let identity = Identity::new(pool.clone(), &config, authz.clone());
    for (claims, expected) in [
        (json!([]), Err(Denial::SourceAccess)),
        (json!(["Readers"]), Ok(())),
        (json!([]), Err(Denial::SourceAccess)),
    ] {
        let principal = identity
            .resolve(VerifiedToken {
                issuer: issuer.into(),
                subject: "alice-id".into(),
                audiences: vec!["obsr-api".into()],
                client_id: None,
                scopes: Vec::new(),
                expires_at: None,
                source: TokenSource::Jwt,
                claims: json!({"preferred_username": "alice", "groups": claims}),
            })
            .await
            .expect("synchronize subject");
        assert_eq!(
            source_access(&authz, &principal, &project, &package).await,
            expected
        );
    }
    valkey.close().await;
    db.close().await;
}
