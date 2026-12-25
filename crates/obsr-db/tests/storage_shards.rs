#![cfg(feature = "testing")]

use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_db::storage::{
    NewCacheShard, NewStorageShard, PgStorageShards, ShardDefault, ShardError, ShardKind,
    ShardMatcher, ShardRule, StorageShard, StorageShardRepository,
};
use obsr_db::testing::TestDb;
use obsr_model::types::ProjectName;
use sqlx::PgTransaction;

#[tokio::test]
async fn cache_registration_and_default_do_not_change_project_routing() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin registrations");
    let src = register(&mut tx, ShardKind::Src, "main", ShardDefault::Promote).await;
    let repo = register(&mut tx, ShardKind::Repo, "main", ShardDefault::Promote).await;
    let cache = NewCacheShard {
        name: "main",
        internal_url: "http://cache-main",
        external_url: "https://cache-main.example.test",
        default: ShardDefault::Promote,
    };
    let original = PgStorageShards
        .register_cache_shard(&mut tx, cache)
        .await
        .expect("register cache main");
    let alternate = PgStorageShards
        .register_cache_shard(
            &mut tx,
            NewCacheShard {
                name: "alternate",
                ..cache
            },
        )
        .await
        .expect("promote another cache shard");
    let refreshed = PgStorageShards
        .register_cache_shard(
            &mut tx,
            NewCacheShard {
                internal_url: "http://cache-main-new",
                default: ShardDefault::Keep,
                ..cache
            },
        )
        .await
        .expect("update the first cache shard in place");
    assert_eq!(refreshed.id, original.id);
    assert!(!refreshed.is_default);

    let project = PgProjects
        .create(&mut tx, &project_name("project"))
        .await
        .expect("route a project while a default cache shard exists");
    let assignments = PgStorageShards
        .shards_of(&mut tx, project.id)
        .await
        .expect("read project assignments")
        .expect("project exists");
    assert_eq!(
        (assignments.src_shard_id, assignments.repo_shard_id),
        (src.id, repo.id)
    );
    tx.commit().await.expect("commit registrations");

    let mut conn = pool.acquire().await.expect("read registrations");
    assert_eq!(
        PgStorageShards
            .list(&mut conn)
            .await
            .expect("list project shards"),
        [repo, src],
    );
    assert_eq!(
        PgStorageShards
            .list_cache_shards(&mut conn)
            .await
            .expect("list cache shards"),
        [alternate.clone(), refreshed],
    );
    assert_eq!(
        PgStorageShards
            .default_cache_shard(&mut conn)
            .await
            .expect("read cache default"),
        Some(alternate),
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn registration_updates_urls_in_place_and_promotes_one_default_per_kind() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin registration transaction");
    let old = register(&mut tx, ShardKind::Src, "main", ShardDefault::Promote).await;
    let repo = register(&mut tx, ShardKind::Repo, "main", ShardDefault::Promote).await;
    let updated = PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: ShardKind::Src,
                name: "main",
                internal_url: "http://src-main-new",
                external_url: "https://src-new.example.test",
                default: ShardDefault::Keep,
            },
        )
        .await
        .expect("refresh registered URLs");
    assert_eq!(
        updated.id, old.id,
        "existing assignments must survive refresh"
    );
    assert!(updated.is_default, "refresh must not clear the default");
    assert_eq!(updated.internal_url, "http://src-main-new");
    assert_eq!(updated.external_url, "https://src-new.example.test");

    let next = register(&mut tx, ShardKind::Src, "next", ShardDefault::Promote).await;
    tx.commit().await.expect("commit registrations");
    let mut conn = pool.acquire().await.expect("read registrations");
    let shards = PgStorageShards.list(&mut conn).await.expect("list shards");
    assert_eq!(
        shards
            .iter()
            .map(|shard| (shard.id, shard.is_default))
            .collect::<Vec<_>>(),
        [(repo.id, true), (old.id, false), (next.id, true)],
        "promoting src must demote its old default but not the repo default",
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn routing_uses_ordered_literal_and_start_anchored_matches_then_fallback() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin rule setup");
    let fallback = register(&mut tx, ShardKind::Src, "fallback", ShardDefault::Promote).await;
    let literal = register(&mut tx, ShardKind::Src, "literal", ShardDefault::Keep).await;
    let regex = register(&mut tx, ShardKind::Src, "regex", ShardDefault::Keep).await;
    let repo = register(
        &mut tx,
        ShardKind::Repo,
        "other-kind",
        ShardDefault::Promote,
    )
    .await;
    PgStorageShards
        .replace_rules(
            &mut tx,
            ShardKind::Src,
            &[
                ShardRule {
                    matcher: ShardMatcher::Prefix("home:team."),
                    shard_id: literal.id,
                },
                ShardRule {
                    matcher: ShardMatcher::Regex(
                        "(?x) home:[a-z]+ | science:[a-z]+ # project families",
                    ),
                    shard_id: regex.id,
                },
            ],
        )
        .await
        .expect("save initial ordered rules");
    tx.commit().await.expect("commit rule setup");

    let mut invalid = pool.begin().await.expect("begin regex validation");
    assert!(matches!(
        PgStorageShards
            .replace_rules(
                &mut invalid,
                ShardKind::Src,
                &[ShardRule {
                    matcher: ShardMatcher::Regex("["),
                    shard_id: regex.id
                }],
            )
            .await,
        Err(ShardError::InvalidRegex(_)),
    ));
    invalid
        .commit()
        .await
        .expect("invalid regex must not abort or alter the transaction");

    let mut mismatched = pool.begin().await.expect("begin wrong kind replacement");
    assert!(matches!(
        PgStorageShards
            .replace_rules(
                &mut mismatched,
                ShardKind::Src,
                &[ShardRule {
                    matcher: ShardMatcher::Prefix("home:"),
                    shard_id: repo.id
                }],
            )
            .await,
        Err(ShardError::ShardKindMismatch {
            kind: ShardKind::Src
        }),
    ));
    mismatched
        .rollback()
        .await
        .expect("preserve previous rules");

    let mut conn = pool.acquire().await.expect("begin routing reads");
    for (name, expected) in [
        ("home:team.alpha", literal.id),
        ("home:teamXalpha", regex.id),
        ("science:release:next", regex.id),
        ("myhome:x", fallback.id),
        ("myscience:release", fallback.id),
        ("Home:team.alpha", fallback.id),
    ] {
        assert_eq!(
            PgStorageShards
                .resolve(&mut conn, ShardKind::Src, &project_name(name))
                .await
                .expect("resolve src shard"),
            expected,
            "routing for {name}",
        );
    }
    assert_eq!(
        PgStorageShards
            .resolve(&mut conn, ShardKind::Repo, &project_name("home:team.alpha"))
            .await
            .expect("resolve independently configured repo shard"),
        repo.id,
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn project_creation_requires_shards_and_pins_both_assignments() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin project setup");
    let src = register(&mut tx, ShardKind::Src, "src-main", ShardDefault::Promote).await;
    let alternate = register(&mut tx, ShardKind::Src, "src-alt", ShardDefault::Keep).await;
    let old_name = project_name("team:existing");
    assert!(matches!(
        PgProjects.create(&mut tx, &old_name).await,
        Err(ProjectError::Shard(ShardError::Unresolvable {
            kind: ShardKind::Repo
        })),
    ));
    let repo = register(&mut tx, ShardKind::Repo, "repo-main", ShardDefault::Promote).await;
    let old = PgProjects
        .create(&mut tx, &old_name)
        .await
        .expect("create project on defaults");
    tx.commit().await.expect("commit first project");

    let mut tx = pool.begin().await.expect("begin rule change");
    PgStorageShards
        .replace_rules(
            &mut tx,
            ShardKind::Src,
            &[ShardRule {
                matcher: ShardMatcher::Prefix("team:"),
                shard_id: alternate.id,
            }],
        )
        .await
        .expect("send future projects to new shard");
    let new = PgProjects
        .create(&mut tx, &project_name("team:new"))
        .await
        .expect("create project under changed rules");
    tx.commit()
        .await
        .expect("commit rule change and new project");

    let mut conn = pool
        .acquire()
        .await
        .expect("read saved project assignments");
    for (project_id, expected_src) in [(old.id, src.id), (new.id, alternate.id)] {
        let assigned = PgStorageShards
            .shards_of(&mut conn, project_id)
            .await
            .expect("read project shards")
            .expect("live project must exist");
        assert_eq!(
            (assigned.src_shard_id, assigned.repo_shard_id),
            (expected_src, repo.id)
        );
    }
    let mutation = sqlx::query("UPDATE projects SET src_shard_id = $1 WHERE id = $2")
        .bind(alternate.id)
        .bind(old.id)
        .execute(&mut *conn)
        .await
        .expect_err("direct shard reassignment must fail");
    assert_eq!(constraint(&mutation), Some("projects_immutable"));
    drop(conn);

    let mut admin = pool.begin().await.expect("begin controlled shard move");
    sqlx::query("SET LOCAL obsr.allow_shard_move = on")
        .execute(&mut *admin)
        .await
        .expect("enable shard move for transaction");
    let wrong_kind = sqlx::query("UPDATE projects SET src_shard_id = $1 WHERE id = $2")
        .bind(repo.id)
        .bind(old.id)
        .execute(&mut *admin)
        .await
        .expect_err("composite foreign key must reject a repo shard as src");
    assert_eq!(constraint(&wrong_kind), Some("projects_src_shard_fk"));
    admin.rollback().await.expect("finish rejected shard move");
    fixture.close().await;
}

async fn register(
    tx: &mut PgTransaction<'_>,
    kind: ShardKind,
    name: &str,
    default: ShardDefault,
) -> StorageShard {
    PgStorageShards
        .register_shard(
            tx,
            NewStorageShard {
                kind,
                name,
                internal_url: "http://storage",
                external_url: "https://storage.example.test",
                default,
            },
        )
        .await
        .expect("register storage shard")
}

fn project_name(value: &str) -> ProjectName {
    ProjectName::try_from(value).expect("valid project name in test")
}

fn constraint(error: &sqlx::Error) -> Option<&str> {
    error.as_database_error().and_then(|db| db.constraint())
}
