#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::build::aggregate::{
    AggregateInput, AggregateOptions, AggregateSelector, PgAggregateInputs,
};
use obsr_db::build::{BuildError, SchedulerEpoch, Target};
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::testing::TestDb;
use obsr_model::types::Arch;
use sqlx::PgPool;
use tokio::time::{sleep, timeout};

const TREE: &str = "0123456789abcdef0123456789abcdef";

struct Fixture {
    test: TestDb,
    upstream_project_id: i64,
    downstream_project_id: i64,
    source: Target,
    target: Target,
    alternate: Target,
    package_id: i64,
    revision_id: i64,
}

impl Fixture {
    async fn new() -> Self {
        let test = TestDb::start().await;
        let pool = test.db().pool();
        sqlx::query(
            "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
             VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                    ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
        )
        .execute(pool)
        .await
        .expect("seed shard assignments");
        let upstream_project_id = project(pool, "Upstream").await;
        let downstream_project_id = project(pool, "Downstream").await;
        let source = repository(pool, upstream_project_id, "input").await;
        let target = repository(pool, downstream_project_id, "output").await;
        let alternate = repository(pool, downstream_project_id, "alternate").await;
        let package_id = package(pool, downstream_project_id, "aggregate").await;
        let revision_id = revision(pool, package_id, 1).await;
        Self {
            test,
            upstream_project_id,
            downstream_project_id,
            source,
            target,
            alternate,
            package_id,
            revision_id,
        }
    }

    fn pool(&self) -> &PgPool {
        self.test.db().pool()
    }

    async fn elect(&self, arch: &Arch) -> (Leadership, SchedulerEpoch) {
        let elector = LeaderElector::new(self.test.db());
        let name = SchedulerEpoch::election_name(arch);
        let leader = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(leader) = elector.acquire(&name, "aggregate").await.expect("elect") {
                    break leader;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("scheduler election becomes available");
        let epoch = SchedulerEpoch {
            arch: arch.clone(),
            epoch: leader.epoch(),
        };
        (leader, epoch)
    }
}

async fn project(pool: &PgPool, name: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT $1, src.id, repo.id
         FROM storage_shards src CROSS JOIN storage_shards repo
         WHERE src.kind = 'src' AND repo.kind = 'repo' RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("create project")
}

async fn repository(pool: &PgPool, project_id: i64, name: &str) -> Target {
    let repository_id = sqlx::query_scalar(
        "WITH repository AS (
             INSERT INTO repositories (project_id, name) VALUES ($1, $2) RETURNING id
         ), configured AS (
             INSERT INTO repository_architectures (repository_id, arch, position)
             SELECT id, arch, position FROM repository
             CROSS JOIN (VALUES ('x86_64', 0), ('aarch64', 1)) AS arches(arch, position)
         )
         SELECT id FROM repository",
    )
    .bind(project_id)
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("create repository with both architectures");
    Target {
        repository_id,
        arch: "x86_64".parse().expect("valid architecture"),
    }
}

async fn package(pool: &PgPool, project_id: i64, name: &str) -> i64 {
    sqlx::query_scalar("INSERT INTO packages (project_id, name) VALUES ($1, $2) RETURNING id")
        .bind(project_id)
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("create package")
}

async fn revision(pool: &PgPool, package_id: i64, rev: i64) -> i64 {
    sqlx::query(
        "INSERT INTO source_trees (package_id, srcmd5) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(package_id)
    .bind(TREE)
    .execute(pool)
    .await
    .expect("seed revision tree");
    sqlx::query_scalar(
        "INSERT INTO source_revisions (package_id, rev, srcmd5, user_login)
         VALUES ($1, $2, $3, 'builder') RETURNING id",
    )
    .bind(package_id)
    .bind(rev)
    .bind(TREE)
    .fetch_one(pool)
    .await
    .expect("create revision")
}

fn input(source: &Target, package: Option<&str>) -> AggregateInput {
    AggregateInput {
        source: source.clone(),
        selector: package.map_or(AggregateSelector::Repository, |name| {
            AggregateSelector::Package(name.parse().expect("valid build container"))
        }),
        binaries: Vec::new(),
        options: AggregateOptions::default(),
    }
}

#[tokio::test]
async fn replaces_and_clears_only_one_ordered_input_group() {
    let f = Fixture::new().await;
    let (_leader, epoch) = f.elect(&f.target.arch).await;
    let aarch64 = Target {
        repository_id: f.source.repository_id,
        arch: "aarch64".parse().expect("valid architecture"),
    };
    let filtered = AggregateInput {
        binaries: vec!["tool-devel".into(), "tool".into()],
        options: AggregateOptions {
            no_sources: true,
            no_updateinfo: true,
            resign: Some(false),
        },
        ..input(&aarch64, Some("tool:tests"))
    };
    let whole = input(&f.source, None);
    let group = [filtered, whole.clone()];
    let mut tx = f.pool().begin().await.expect("begin registration");
    PgAggregateInputs
        .replace(&mut tx, &epoch, f.revision_id, &f.target, &group)
        .await
        .expect("register ordered aggregate inputs");
    PgAggregateInputs
        .replace(
            &mut tx,
            &epoch,
            f.revision_id,
            &f.alternate,
            std::slice::from_ref(&whole),
        )
        .await
        .expect("register independent target");
    tx.commit().await.expect("commit ordered inputs");

    let mut tx = f.pool().begin().await.expect("begin shorter replacement");
    PgAggregateInputs
        .replace(
            &mut tx,
            &epoch,
            f.revision_id,
            &f.target,
            std::slice::from_ref(&whole),
        )
        .await
        .expect("replace group with one input");
    assert_eq!(
        PgAggregateInputs
            .list(&mut tx, f.revision_id, &f.target)
            .await
            .expect("read uncommitted replacement"),
        std::slice::from_ref(&whole),
    );
    tx.rollback().await.expect("discard shorter replacement");
    let mut conn = f.pool().acquire().await.expect("acquire connection");
    assert_eq!(
        PgAggregateInputs
            .list(&mut conn, f.revision_id, &f.target)
            .await
            .expect("read original ordered group"),
        group,
    );

    let mut tx = f.pool().begin().await.expect("begin clearing group");
    PgAggregateInputs
        .replace(&mut tx, &epoch, f.revision_id, &f.target, &[])
        .await
        .expect("clear aggregate group");
    tx.commit().await.expect("commit clear");
    assert!(
        PgAggregateInputs
            .list(&mut conn, f.revision_id, &f.target)
            .await
            .expect("read cleared group")
            .is_empty(),
    );
    assert_eq!(
        PgAggregateInputs
            .list(&mut conn, f.revision_id, &f.alternate)
            .await
            .expect("read independent target"),
        [whole],
    );
}

#[tokio::test]
async fn reverse_lookup_combines_exact_and_whole_repo_inputs_only_at_live_heads() {
    let f = Fixture::new().await;
    let (_leader, epoch) = f.elect(&f.target.arch).await;
    let whole_package_id = package(f.pool(), f.downstream_project_id, "whole").await;
    let whole_revision_id = revision(f.pool(), whole_package_id, 1).await;
    let mut tx = f.pool().begin().await.expect("begin registration");
    for (revision_id, target, inputs) in [
        (
            f.revision_id,
            &f.target,
            vec![
                input(&f.source, Some("tool")),
                input(&f.source, Some("tool")),
            ],
        ),
        (
            f.revision_id,
            &f.alternate,
            vec![input(&f.source, Some("tool:tests"))],
        ),
        (whole_revision_id, &f.target, vec![input(&f.source, None)]),
    ] {
        PgAggregateInputs
            .replace(&mut tx, &epoch, revision_id, target, &inputs)
            .await
            .expect("register reverse lookup inputs");
    }
    tx.commit().await.expect("commit reverse lookup inputs");

    let base = f.revision_id;
    let whole = whole_revision_id;
    let output = f.target.repository_id;
    let alternate = f.alternate.repository_id;
    let other_arch = Target {
        repository_id: f.source.repository_id,
        arch: "aarch64".parse().expect("valid architecture"),
    };
    let mut conn = f.pool().acquire().await.expect("acquire connection");
    for (source, updated, expected) in [
        (&f.source, "tool", vec![(base, output), (whole, output)]),
        (
            &f.source,
            "tool:tests",
            vec![(whole, output), (base, alternate)],
        ),
        (&f.source, "unrelated:tests", vec![(whole, output)]),
        (&other_arch, "tool", vec![]),
        (&f.target, "tool", vec![]),
    ] {
        let actual: Vec<_> = PgAggregateInputs
            .dependents(
                &mut conn,
                source,
                &updated.parse().expect("valid build container"),
            )
            .await
            .expect("query target wakeups")
            .into_iter()
            .map(|row| (row.revision_id, row.target.repository_id))
            .collect();
        assert_eq!(actual, expected, "dependencies of {source:?}/{updated}");
    }

    revision(f.pool(), f.package_id, 2).await;
    let updated = "tool:tests".parse().expect("valid build container");
    let dependents = PgAggregateInputs
        .dependents(&mut conn, &f.source, &updated)
        .await
        .expect("query dependents after new HEAD");
    let [dependent] = dependents.as_slice() else {
        panic!("new HEAD without inputs must hide revision {base}: {dependents:?}");
    };
    assert_eq!(dependent.package_id, whole_package_id);
    assert_eq!(dependent.revision_id, whole_revision_id);
    assert_eq!(dependent.target, f.target);

    sqlx::query("UPDATE packages SET deleted_at = now() WHERE id = $1")
        .bind(whole_package_id)
        .execute(f.pool())
        .await
        .expect("soft-delete last dependent");
    assert!(
        PgAggregateInputs
            .dependents(&mut conn, &f.source, &updated)
            .await
            .expect("query dependents after delete")
            .is_empty(),
    );
}

#[tokio::test]
async fn only_the_current_scheduler_can_replace_a_live_target_head() {
    let f = Fixture::new().await;
    let (leader, old_epoch) = f.elect(&f.target.arch).await;
    drop(leader);
    let (_leader, epoch) = f.elect(&f.target.arch).await;
    let current = revision(f.pool(), f.package_id, 3).await;
    let older = revision(f.pool(), f.package_id, 2).await;
    let wrong_arch = "aarch64".parse().expect("valid architecture");
    let (_other_leader, wrong_epoch) = f.elect(&wrong_arch).await;
    let mut tx = f.pool().begin().await.expect("begin replacement checks");
    for invalid_epoch in [&old_epoch, &wrong_epoch] {
        assert!(matches!(
            PgAggregateInputs
                .replace(&mut tx, invalid_epoch, current, &f.target, &[])
                .await,
            Err(BuildError::Fenced),
        ));
    }
    assert!(matches!(
        PgAggregateInputs
            .replace(&mut tx, &epoch, older, &f.target, &[])
            .await,
        Err(BuildError::Conflict),
    ));
    assert!(matches!(
        PgAggregateInputs
            .replace(&mut tx, &epoch, current, &f.source, &[])
            .await,
        Err(BuildError::Conflict),
    ));
    PgAggregateInputs
        .replace(
            &mut tx,
            &epoch,
            current,
            &f.target,
            &[input(&f.source, None)],
        )
        .await
        .expect("higher source rev remains HEAD despite the later row ID");
    tx.commit().await.expect("commit authorized replacement");
}

#[tokio::test]
async fn replace_rejects_repeatable_read_after_head_advances() {
    let f = Fixture::new().await;
    let (_leader, epoch) = f.elect(&f.target.arch).await;
    let mut snapshot = f.pool().begin().await.expect("begin snapshot transaction");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *snapshot)
        .await
        .expect("select repeatable read for the transaction");
    let head: i64 = sqlx::query_scalar(
        "SELECT id FROM source_revisions WHERE package_id = $1 ORDER BY rev DESC LIMIT 1",
    )
    .bind(f.package_id)
    .fetch_one(&mut *snapshot)
    .await
    .expect("pin the snapshot before HEAD advances");
    assert_eq!(head, f.revision_id);

    // The open snapshot holds its connection. The pool commits the new
    // revision on a second connection without updating the package row.
    revision(f.pool(), f.package_id, 2).await;

    let result = PgAggregateInputs
        .replace(
            &mut snapshot,
            &epoch,
            head,
            &f.target,
            &[input(&f.source, None)],
        )
        .await;
    assert!(
        matches!(result, Err(BuildError::InvalidInput)),
        "a stale snapshot must not authorize replacing inputs: {result:?}",
    );
    snapshot.commit().await.expect("end rejected transaction");

    let mut conn = f.pool().acquire().await.expect("acquire connection");
    assert!(
        PgAggregateInputs
            .list(&mut conn, head, &f.target)
            .await
            .expect("read inputs for the superseded revision")
            .is_empty(),
        "the rejected replacement must not persist inputs",
    );
}

#[tokio::test]
async fn deleting_and_recreating_either_repository_does_not_restore_edges() {
    let f = Fixture::new().await;
    let (_leader, epoch) = f.elect(&f.target.arch).await;
    let changed = "tool".parse().expect("valid build container");
    let mut conn = f.pool().acquire().await.expect("acquire connection");
    let mut source = f.source.clone();
    for (deleted, project_id, name) in [
        (&f.source, f.upstream_project_id, "input"),
        (&f.target, f.downstream_project_id, "output"),
    ] {
        let mut tx = f
            .pool()
            .begin()
            .await
            .expect("begin aggregate registration");
        PgAggregateInputs
            .replace(
                &mut tx,
                &epoch,
                f.revision_id,
                &f.target,
                &[input(&source, None)],
            )
            .await
            .expect("record aggregate edge");
        tx.commit().await.expect("commit aggregate edge");
        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(deleted.repository_id)
            .execute(f.pool())
            .await
            .expect("remove repository without a dangling aggregate reference");
        let recreated = repository(f.pool(), project_id, name).await;
        if deleted == &f.source {
            source = recreated;
        }
        assert!(
            PgAggregateInputs
                .dependents(&mut conn, &source, &changed)
                .await
                .expect("query after repository recreation")
                .is_empty(),
        );
        assert!(
            PgAggregateInputs
                .list(&mut conn, f.revision_id, &f.target)
                .await
                .expect("query group after repository recreation")
                .is_empty(),
        );
    }
}
