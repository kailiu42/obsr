#![cfg(feature = "testing")]

use std::time::Duration;

use obsr_db::source::scm::queue::{PgScmQueue, ScmClaim};
use obsr_db::source::scm::{self, ScmState};
use obsr_db::testing::TestDb;
use obsr_db::yocto::layers::{self, LayerCommit, LayerEntry, LayerError, NewLayerSnapshot};
use obsr_db::yocto::projects::{self, YoctoProjectError};
use obsr_model::scm::{CommitSha, ScmUrl};
use obsr_model::types::Sha256;
use obsr_model::yocto::{YoctoPackageKind, YoctoRole};
use sqlx::PgPool;

const FIRST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEXT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_DIGEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const URL: &str = "https://git.example.org/meta.git?subdir=layers/meta#main";

#[tokio::test]
async fn projection_preserves_all_versions_and_appends_and_rewind_reuses_snapshot() {
    let (test, project) = setup(YoctoRole::Layer, URL).await;
    let pool = test.db().pool();
    let claim = claim_next(&test).await;
    let manifest = [
        entry(
            "app/busybox_1.34.bb",
            "busybox",
            YoctoPackageKind::Recipe,
            Some("1.34"),
        ),
        entry(
            "app/busybox_1.35.bb",
            "busybox",
            YoctoPackageKind::Recipe,
            Some("1.35"),
        ),
        entry(
            "app/busybox_%.bbappend",
            "busybox",
            YoctoPackageKind::Append,
            Some("%"),
        ),
        entry(
            "app/local_%.bbappend",
            "local",
            YoctoPackageKind::Append,
            Some("%"),
        ),
    ];
    let first = publish(pool, &claim, FIRST, DIGEST, &manifest).await;
    let original_packages = live_packages(pool, project).await;
    assert_eq!(
        original_packages
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["busybox", "local"]
    );
    let mut conn = pool.acquire().await.expect("read snapshots");
    let mut persisted = layers::entries(&mut conn, project, first.snapshot.id)
        .await
        .expect("read the first manifest");
    let mut sorted = manifest.clone();
    sorted.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    persisted.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    assert_eq!(persisted, sorted);
    assert_eq!(
        first.snapshot.subdir.as_ref().map(|p| p.as_str()),
        Some("layers/meta")
    );
    assert_eq!(
        first.snapshot.commit_author.as_deref(),
        Some("Alice <alice@example.org>")
    );
    drop(conn);

    request_sync(pool, project).await;
    let next = publish(
        pool,
        &claim_next(&test).await,
        NEXT,
        OTHER_DIGEST,
        &manifest[..1],
    )
    .await;
    assert_ne!(next.snapshot.id, first.snapshot.id);
    assert_eq!(live_packages(pool, project).await, original_packages[..1]);

    request_sync(pool, project).await;
    let rewind = publish(pool, &claim_next(&test).await, FIRST, DIGEST, &sorted).await;
    assert_eq!(rewind.snapshot, first.snapshot);
    let rewound_packages = live_packages(pool, project).await;
    assert_eq!(rewound_packages[0], original_packages[0]);
    assert_eq!(rewound_packages[1].0, original_packages[1].0);
    assert_ne!(
        rewound_packages[1].1, original_packages[1].1,
        "reappearance must get a fresh row"
    );

    let mut conn = pool.acquire().await.expect("read current snapshot");
    assert_eq!(
        layers::current(&mut conn, project)
            .await
            .expect("snapshot head"),
        Some(first.snapshot.clone())
    );
    assert_eq!(
        layers::by_commit(
            &mut conn,
            project,
            &first.snapshot.commit_sha,
            claim.item.url.subdir(),
        )
        .await
        .expect("resolve commit pin"),
        Some(first.snapshot.clone())
    );
    assert!(
        layers::by_commit(&mut conn, project, &first.snapshot.commit_sha, None)
            .await
            .expect("root subdir lookup")
            .is_none()
    );
    let events: Vec<(i64, String)> = sqlx::query_as(
        "SELECT (payload ->> 'snapshot_id')::bigint, payload ->> 'commit_sha'
         FROM events WHERE kind = 'layer.synced' ORDER BY id",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("read the projection events");
    assert_eq!(
        events,
        [
            (first.snapshot.id, FIRST.to_owned()),
            (next.snapshot.id, NEXT.to_owned()),
            (first.snapshot.id, FIRST.to_owned())
        ]
    );
    assert_eq!(
        scm::find_source(&mut conn, project, None)
            .await
            .expect("read finished source")
            .expect("registered source")
            .current_commit,
        Some(first.snapshot.commit_sha)
    );
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn immutable_snapshot_rejects_manifest_or_entry_changes_even_when_commit_matches() {
    let (test, project) = setup(YoctoRole::Layer, URL).await;
    let pool = test.db().pool();
    let manifest = [entry(
        "app/foo_1.bb",
        "foo",
        YoctoPackageKind::Recipe,
        Some("1"),
    )];
    let first = publish(pool, &claim_next(&test).await, FIRST, DIGEST, &manifest).await;
    request_sync(pool, project).await;
    let claim = claim_next(&test).await;
    let mut tx = pool.begin().await.expect("begin conflicting scan attempts");
    for (digest, entries) in [
        (OTHER_DIGEST, manifest.as_slice()),
        (DIGEST, &[]),
        (
            DIGEST,
            &[entry(
                "app/foo_1.bb",
                "foo",
                YoctoPackageKind::Recipe,
                Some("2"),
            )],
        ),
    ] {
        let sha = FIRST.parse().expect("commit SHA");
        let digest = digest.parse().expect("manifest SHA");
        assert!(matches!(
            layers::commit(&mut tx, &claim, scan(&sha, &digest, entries)).await,
            Err(LayerError::SnapshotConflict)
        ));
    }
    tx.commit()
        .await
        .expect("failed attempts leave outer transaction usable");
    let repeated = publish(pool, &claim, FIRST, DIGEST, &manifest).await;
    assert_eq!(repeated.snapshot, first.snapshot);
    assert!(
        sqlx::query("UPDATE yocto_layer_snapshots SET commit_subject = 'changed' WHERE id = $1")
            .bind(first.snapshot.id)
            .execute(pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("UPDATE yocto_layer_entries SET version = '2' WHERE snapshot_id = $1")
            .bind(first.snapshot.id)
            .execute(pool)
            .await
            .is_err()
    );
    test.close().await;
}

#[tokio::test]
async fn project_lock_blocks_sync_and_absent_locked_packages_keep_rows_and_flags() {
    let (test, project) = setup(YoctoRole::Layer, URL).await;
    let pool = test.db().pool();
    let manifest = [
        entry("app/keep_1.bb", "keep", YoctoPackageKind::Recipe, Some("1")),
        entry("app/drop_1.bb", "drop", YoctoPackageKind::Recipe, Some("1")),
    ];
    let first = publish(pool, &claim_next(&test).await, FIRST, DIGEST, &manifest).await;
    let packages = live_packages(pool, project).await;
    let keep_id = packages[1].1;
    sqlx::query(
        "INSERT INTO flags (project_id, package_id, kind, state, position)
         VALUES ($1, NULL, 'lock', 'enable', 0), ($1, $2, 'lock', 'enable', 0),
                ($1, $2, 'build', 'disable', 1)",
    )
    .bind(project)
    .bind(keep_id)
    .execute(pool)
    .await
    .expect("set project and package locks");
    request_sync(pool, project).await;
    let claim = claim_next(&test).await;
    let mut tx = pool.begin().await.expect("begin locked projection");
    let sha = NEXT.parse().expect("commit SHA");
    let digest = OTHER_DIGEST.parse().expect("manifest SHA");
    assert!(matches!(
        layers::commit(&mut tx, &claim, scan(&sha, &digest, &[])).await,
        Err(LayerError::ProjectLocked)
    ));
    assert_eq!(
        layers::current(&mut tx, project)
            .await
            .expect("read unchanged head"),
        Some(first.snapshot)
    );
    sqlx::query("DELETE FROM flags WHERE project_id = $1 AND package_id IS NULL")
        .bind(project)
        .execute(&mut *tx)
        .await
        .expect("clear only project lock");
    tx.commit().await.expect("commit unlock");

    let next = publish(pool, &claim, NEXT, OTHER_DIGEST, &[]).await;
    assert_eq!(
        next.kept_locked
            .iter()
            .map(|name| name.as_str())
            .collect::<Vec<_>>(),
        ["keep"]
    );
    assert_eq!(
        live_packages(pool, project).await,
        [("keep".to_owned(), keep_id)]
    );
    let flags: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, state FROM flags WHERE package_id = $1 ORDER BY position")
            .bind(keep_id)
            .fetch_all(pool)
            .await
            .expect("read retained package flags");
    assert_eq!(
        flags,
        [
            ("lock".to_owned(), "enable".to_owned()),
            ("build".to_owned(), "disable".to_owned())
        ]
    );
    test.close().await;
}

#[tokio::test]
async fn rollback_at_pointer_leaves_projection_and_claim_unchanged() {
    assert_atomic_rollback(
        "CREATE TRIGGER fail_projection BEFORE UPDATE OF current_snapshot_id ON yocto_projects
         FOR EACH ROW EXECUTE FUNCTION reject_projection()",
    )
    .await;
}

#[tokio::test]
async fn rollback_at_outbox_leaves_projection_pointer_and_claim_unchanged() {
    assert_atomic_rollback(
        "CREATE TRIGGER fail_projection BEFORE INSERT ON events
         FOR EACH ROW WHEN (NEW.kind = 'layer.synced') EXECUTE FUNCTION reject_projection()",
    )
    .await;
}

async fn assert_atomic_rollback(trigger: &'static str) {
    let (test, project) = setup(YoctoRole::Layer, URL).await;
    let pool = test.db().pool();
    let old = [entry(
        "app/old_1.bb",
        "old",
        YoctoPackageKind::Recipe,
        Some("1"),
    )];
    let first = publish(pool, &claim_next(&test).await, FIRST, DIGEST, &old).await;
    let original = live_packages(pool, project).await;
    request_sync(pool, project).await;
    let claim = claim_next(&test).await;
    let mut tx = pool.begin().await.expect("begin an injected failure");
    sqlx::query(
        "CREATE FUNCTION reject_projection() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'injected projection failure'; END $$",
    )
    .execute(&mut *tx)
    .await
    .expect("install failure function");
    sqlx::query(trigger)
        .execute(&mut *tx)
        .await
        .expect("inject late failure");
    let next = [entry(
        "app/new_1.bb",
        "new",
        YoctoPackageKind::Recipe,
        Some("1"),
    )];
    let sha = NEXT.parse().expect("commit SHA");
    let digest = OTHER_DIGEST.parse().expect("manifest SHA");
    assert!(matches!(
        layers::commit(&mut tx, &claim, scan(&sha, &digest, &next)).await,
        Err(LayerError::Database(sqlx::Error::Database(error)))
            if error.message() == "injected projection failure"
    ));
    tx.commit()
        .await
        .expect("savepoint must allow the outer transaction to commit");

    let mut conn = pool.acquire().await.expect("read after the rejected scan");
    assert_eq!(
        layers::history(&mut conn, project)
            .await
            .expect("history unchanged"),
        std::slice::from_ref(&first.snapshot)
    );
    assert_eq!(
        layers::current(&mut conn, project)
            .await
            .expect("head unchanged"),
        Some(first.snapshot.clone())
    );
    let registration = scm::find_source(&mut conn, project, None)
        .await
        .expect("read source")
        .expect("registered source");
    assert_eq!(registration.state, ScmState::Running);
    assert_eq!(registration.current_commit, Some(first.snapshot.commit_sha));
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'layer.synced'")
        .fetch_one(&mut *conn)
        .await
        .expect("count successful projection events");
    assert_eq!(events, 1);
    assert_eq!(live_packages(pool, project).await, original);
    drop(conn);
    sqlx::query("DROP FUNCTION reject_projection() CASCADE")
        .execute(pool)
        .await
        .expect("disable failure injection");
    publish(pool, &claim, NEXT, OTHER_DIGEST, &next).await;
    test.close().await;
}

#[tokio::test]
async fn bitbake_requires_empty_manifest_and_honors_fixed_commit() {
    let fixed_url = format!("https://git.example.org/bitbake.git#{FIRST}");
    let (test, project) = setup(YoctoRole::Bitbake, &fixed_url).await;
    let pool = test.db().pool();
    let claim = claim_next(&test).await;
    let mut tx = pool.begin().await.expect("begin fixed BitBake scan");
    let wrong = NEXT.parse().expect("another commit SHA");
    let fixed = FIRST.parse().expect("fixed commit SHA");
    let digest = DIGEST.parse().expect("manifest SHA");
    assert!(matches!(
        layers::commit(&mut tx, &claim, scan(&wrong, &digest, &[])).await,
        Err(LayerError::FixedCommitMismatch)
    ));
    let unwanted = [entry("foo.bb", "foo", YoctoPackageKind::Recipe, None)];
    assert!(matches!(
        layers::commit(&mut tx, &claim, scan(&fixed, &digest, &unwanted)).await,
        Err(LayerError::InvalidManifest)
    ));
    let result = layers::commit(&mut tx, &claim, scan(&fixed, &digest, &[]))
        .await
        .expect("accept a BitBake snapshot without entries");
    assert_eq!(result.snapshot.commit_sha, fixed);
    tx.commit().await.expect("commit the BitBake snapshot");
    assert!(live_packages(pool, project).await.is_empty());
    test.close().await;
}

#[tokio::test]
async fn claim_cannot_be_redirected_to_another_subdir() {
    let (test, project) = setup(YoctoRole::Layer, URL).await;
    let pool = test.db().pool();
    let claim = claim_next(&test).await;
    let mut changed = claim.clone();
    changed.item.url = ScmUrl::parse("https://git.example.org/meta.git?subdir=elsewhere#main")
        .expect("valid but unclaimed URL");
    let mut tx = pool.begin().await.expect("begin the redirected scan");
    let sha = FIRST.parse().expect("commit SHA");
    let digest = DIGEST.parse().expect("manifest SHA");
    assert!(matches!(
        layers::commit(&mut tx, &changed, scan(&sha, &digest, &[])).await,
        Err(LayerError::Scm(_))
    ));
    assert!(
        layers::history(&mut tx, project)
            .await
            .expect("read history")
            .is_empty()
    );
    tx.commit().await.expect("commit the outer transaction");
    publish(pool, &claim, FIRST, DIGEST, &[]).await;
    test.close().await;
}

#[tokio::test]
async fn snapshot_identity_includes_subdir_and_pointer_cannot_cross_projects() {
    let (test, project) = setup(YoctoRole::Layer, URL).await;
    let pool = test.db().pool();
    let first_claim = claim_next(&test).await;
    let first = publish(pool, &first_claim, FIRST, DIGEST, &[]).await;
    let mut tx = pool.begin().await.expect("begin source reconfiguration");
    let url = ScmUrl::parse("https://git.example.org/meta.git?subdir=layers/other#main")
        .expect("valid replacement URL");
    scm::set_source(&mut tx, project, None, &url)
        .await
        .expect("schedule the newly configured subdir");
    let other = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT 'OtherLayer', src_shard_id, repo_shard_id FROM projects WHERE id = $1
         RETURNING id",
    )
    .bind(project)
    .fetch_one(&mut *tx)
    .await
    .expect("create another layer project");
    projects::install_role(&mut tx, other, YoctoRole::Layer)
        .await
        .expect("install the other layer role");
    tx.commit().await.expect("publish source reconfiguration");

    let second = publish(pool, &claim_next(&test).await, FIRST, OTHER_DIGEST, &[]).await;
    assert_ne!(first.snapshot.id, second.snapshot.id);
    let mut conn = pool.acquire().await.expect("read subdir-specific pins");
    for snapshot in [first.snapshot, second.snapshot] {
        assert_eq!(
            layers::by_commit(
                &mut conn,
                project,
                &snapshot.commit_sha,
                snapshot.subdir.as_ref()
            )
            .await
            .expect("resolve the exact commit and subdir"),
            Some(snapshot)
        );
    }
    let cross_project =
        sqlx::query("UPDATE yocto_projects SET current_snapshot_id = $2 WHERE project_id = $1")
            .bind(other)
            .bind(
                layers::current(&mut conn, project)
                    .await
                    .expect("read active snapshot")
                    .expect("snapshot head")
                    .id,
            )
            .execute(&mut *conn)
            .await;
    assert!(matches!(
        cross_project,
        Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation()
    ));
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn role_installation_rejects_incompatible_existing_source_and_cannot_change_roles() {
    let (test, project) = setup_project().await;
    let pool = test.db().pool();
    let mut tx = pool.begin().await.expect("begin role setup");
    let url = ScmUrl::parse("https://git.example.org/meta.git?lfs=0#main")
        .expect("valid ordinary SCM URL");
    scm::set_source(&mut tx, project, None, &url)
        .await
        .expect("register ordinary source");
    assert!(matches!(
        projects::install_role(&mut tx, project, YoctoRole::Layer).await,
        Err(YoctoProjectError::InvalidSource)
    ));
    scm::remove_source(&mut tx, project, None)
        .await
        .expect("remove incompatible source");
    sqlx::query("INSERT INTO packages (project_id, name) VALUES ($1, 'already-live')")
        .bind(project)
        .execute(&mut *tx)
        .await
        .expect("seed existing package");
    assert!(matches!(
        projects::install_role(&mut tx, project, YoctoRole::Layer).await,
        Err(YoctoProjectError::LivePackages)
    ));
    sqlx::query("UPDATE packages SET deleted_at = now() WHERE project_id = $1")
        .bind(project)
        .execute(&mut *tx)
        .await
        .expect("archive existing package");
    projects::install_role(&mut tx, project, YoctoRole::Layer)
        .await
        .expect("archived packages do not prevent role installation");
    assert!(matches!(
        projects::install_role(&mut tx, project, YoctoRole::Bitbake).await,
        Err(YoctoProjectError::RoleConflict)
    ));
    tx.commit().await.expect("commit installed layer role");
    assert!(
        sqlx::query("UPDATE yocto_projects SET role = 'bitbake' WHERE project_id = $1")
            .bind(project)
            .execute(pool)
            .await
            .is_err()
    );
    test.close().await;
}

fn entry(path: &str, name: &str, kind: YoctoPackageKind, version: Option<&str>) -> LayerEntry {
    LayerEntry {
        path: path.parse().expect("valid recipe path"),
        package_name: name.parse().expect("valid package name"),
        kind,
        version: version.map(str::to_owned),
    }
}

fn scan<'a>(
    sha: &'a CommitSha,
    digest: &'a Sha256,
    entries: &'a [LayerEntry],
) -> NewLayerSnapshot<'a> {
    NewLayerSnapshot {
        commit_sha: sha,
        manifest_sha256: digest,
        commit_time: None,
        commit_author: Some("Alice <alice@example.org>"),
        commit_subject: Some("Test snapshot"),
        entries,
    }
}

async fn publish(
    pool: &PgPool,
    claim: &ScmClaim,
    sha: &str,
    digest: &str,
    manifest: &[LayerEntry],
) -> LayerCommit {
    let mut tx = pool.begin().await.expect("begin projection");
    let sha = sha.parse().expect("commit SHA");
    let digest = digest.parse().expect("manifest SHA");
    let result = layers::commit(&mut tx, claim, scan(&sha, &digest, manifest))
        .await
        .expect("commit projection and finish its lease");
    tx.commit().await.expect("publish projection");
    result
}

async fn claim_next(test: &TestDb) -> ScmClaim {
    PgScmQueue::new(test.db())
        .claim(1, Duration::from_secs(120), "yocto-layer-test")
        .await
        .expect("claim pending source")
        .pop()
        .expect("one pending source")
}

async fn request_sync(pool: &PgPool, project: i64) {
    let mut tx = pool.begin().await.expect("begin scheduling");
    scm::request_sync(&mut tx, project, None)
        .await
        .expect("schedule another scan");
    tx.commit().await.expect("publish scheduled scan");
}

async fn live_packages(pool: &PgPool, project: i64) -> Vec<(String, i64)> {
    sqlx::query_as(
        "SELECT name, id FROM packages WHERE project_id = $1 AND deleted_at IS NULL ORDER BY name",
    )
    .bind(project)
    .fetch_all(pool)
    .await
    .expect("read live package projection")
}

async fn setup(role: YoctoRole, url: &str) -> (TestDb, i64) {
    let (test, project) = setup_project().await;
    let mut tx = test.db().pool().begin().await.expect("begin source setup");
    projects::install_role(&mut tx, project, role)
        .await
        .expect("install role");
    scm::set_source(
        &mut tx,
        project,
        None,
        &ScmUrl::parse(url).expect("valid SCM URL"),
    )
    .await
    .expect("register the SCM source");
    tx.commit().await.expect("publish source registration");
    (test, project)
}

async fn setup_project() -> (TestDb, i64) {
    let test = TestDb::start().await;
    let pool = test.db().pool();
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url) VALUES
         ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
         ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(pool)
    .await
    .expect("create fixture shards");
    let project = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         VALUES ('LayerTest', (SELECT id FROM storage_shards WHERE kind = 'src'),
                 (SELECT id FROM storage_shards WHERE kind = 'repo')) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("create fixture project");
    (test, project)
}
