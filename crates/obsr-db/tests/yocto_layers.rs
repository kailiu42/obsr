#![cfg(feature = "testing")]

use std::fmt::Debug;
use std::future::Future;
use std::pin::pin;
use std::time::Duration;

use obsr_db::source::packages::{
    DevelopmentPackage, PackageError, PackageFields, PackageMetaSpec, PackageRepository, PgPackages,
};
use obsr_db::source::projects::{PageLimit, PgProjects, ProjectRepository};
use obsr_db::source::references::PackageRef;
use obsr_db::source::scm::queue::{self, PgScmQueue, ScmClaim};
use obsr_db::source::scm::{self, ScmState};
use obsr_db::testing::TestDb;
use obsr_db::yocto::layers::{self, LayerCommit, LayerEntry, LayerError, NewLayerSnapshot};
use obsr_db::yocto::projects::{self, YoctoProjectError};
use obsr_model::scm::{CommitSha, ScmUrl};
use obsr_model::types::Sha256;
use obsr_model::yocto::{YoctoPackageKind, YoctoRole};
use sqlx::{PgConnection, PgPool, PgTransaction};
use tokio::time::timeout;

const FIRST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEXT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_DIGEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const URL: &str = "https://git.example.org/meta.git?subdir=layers/meta#main";
const LAYER_PROJECT: &str = "LayerTest";
const LOCK_DEADLINE: Duration = Duration::from_secs(5);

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
            "app/busybox_1.35.bbappend",
            "busybox",
            YoctoPackageKind::Append,
            Some("1.35"),
        ),
        entry(
            "app/local_%.bbappend",
            "local",
            YoctoPackageKind::Append,
            Some("%"),
        ),
    ];
    let mut tx = pool.begin().await.expect("begin first layer projection");
    let active = queue::find_claim(&mut tx, claim.id, claim.attempt, &claim.item.owner)
        .await
        .expect("recover the project claim");
    let sha = FIRST.parse().expect("commit SHA");
    let digest = DIGEST.parse().expect("manifest SHA");
    let first = layers::commit(&mut tx, &active.claim, scan(&sha, &digest, &manifest))
        .await
        .expect("commit projection with the recovered claim");
    tx.commit().await.expect("publish first layer projection");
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

    let mut tx = pool.begin().await.expect("begin another layer setup");
    let other = create_project(&mut tx, "OtherLayer").await;
    projects::install_role(&mut tx, other, YoctoRole::Layer)
        .await
        .expect("install the other layer role");
    tx.commit().await.expect("publish the other layer");

    let mut conn = pool.acquire().await.expect("read current snapshot");
    let package = "busybox".parse().expect("valid package name");
    assert_eq!(
        layers::entries_for_package(&mut conn, project, first.snapshot.id, &package)
            .await
            .expect("read every busybox recipe and append"),
        sorted[..4]
    );
    assert_eq!(
        layers::entries_for_package(&mut conn, project, next.snapshot.id, &package)
            .await
            .expect("read busybox in a noncurrent snapshot"),
        manifest[..1]
    );
    assert!(
        layers::entries_for_package(&mut conn, other, first.snapshot.id, &package)
            .await
            .expect("query under another live project")
            .is_empty()
    );
    let one = PageLimit::new(1).expect("valid page limit");
    let two = PageLimit::new(2).expect("valid page limit");
    let exact = layers::snapshot_page(&mut conn, project, Some(i64::MAX), two)
        .await
        .expect("read both snapshots below a cursor beyond the head");
    let [newer, older] = &exact.items[..] else {
        panic!("expected two snapshots: {exact:?}");
    };
    assert_eq!(newer, &next.snapshot);
    assert_eq!(older, &first.snapshot);
    assert_eq!(exact.next_before, None);

    let head = layers::snapshot_page(&mut conn, project, None, one)
        .await
        .expect("read the newest snapshot by identity, not the current pointer");
    assert_eq!(head.items, exact.items[..1]);
    assert_eq!(head.next_before, Some(next.snapshot.id));
    let tail = layers::snapshot_page(&mut conn, project, head.next_before, one)
        .await
        .expect("follow the exclusive snapshot cursor");
    assert_eq!(tail.items, exact.items[1..]);
    assert_eq!(tail.next_before, None);

    let out_of_range = layers::snapshot_page(&mut conn, project, Some(0), one)
        .await
        .expect("read below the first snapshot identity");
    assert!(out_of_range.items.is_empty());
    assert_eq!(out_of_range.next_before, None);
    let empty = layers::snapshot_page(&mut conn, other, None, two)
        .await
        .expect("read another layer's empty history");
    assert!(empty.items.is_empty());
    assert_eq!(empty.next_before, None);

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
            active.claim.item.url.subdir(),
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
async fn disappearing_recipe_detaches_cross_project_devel_and_round_trips_metadata() {
    let (test, claim, foo_zlib) = prepare_zlib_removal().await;
    let pool = test.db().pool();
    let mut spec = devel_meta("zlib");
    spec.fields.title = "Foo's zlib".to_owned();
    spec.fields.description = "Local zlib packaging".to_owned();
    let mut tx = pool.begin().await.expect("begin Foo/zlib metadata setup");
    PgPackages
        .replace_meta(&mut tx, foo_zlib, &spec)
        .await
        .expect("point Foo/zlib to the projected zlib");
    tx.commit().await.expect("commit the development reference");
    let mut conn = pool.acquire().await.expect("read Foo/zlib metadata");
    assert_eq!(load_package(&mut conn, foo_zlib).await, spec);
    drop(conn);

    let removed = publish(pool, &claim, NEXT, OTHER_DIGEST, &[]).await;
    assert_eq!(removed.detached_referrers, [package_ref("Foo", "zlib")]);
    assert!(live_packages(pool, claim.item.project_id).await.is_empty());

    let mut tx = pool.begin().await.expect("begin metadata round trip");
    let loaded = load_package(&mut tx, foo_zlib).await;
    spec.fields.devel_package = None;
    assert_eq!(
        loaded, spec,
        "only the removed development reference changes"
    );
    PgPackages
        .replace_meta(&mut tx, foo_zlib, &loaded)
        .await
        .expect("save loaded metadata after the target disappears");
    tx.commit().await.expect("commit the metadata round trip");
    let mut conn = pool.acquire().await.expect("reload Foo/zlib metadata");
    assert_eq!(load_package(&mut conn, foo_zlib).await, spec);
    drop(conn);
    test.close().await;
}

#[tokio::test]
async fn projection_detaches_multiple_targets_but_only_reports_live_referrers() {
    let (test, project) = setup(YoctoRole::Layer, URL).await;
    let pool = test.db().pool();
    let manifest = [
        entry("app/gone-a.bb", "gone-a", YoctoPackageKind::Recipe, None),
        entry("app/gone-z.bb", "gone-z", YoctoPackageKind::Recipe, None),
        entry("app/locked.bb", "locked", YoctoPackageKind::Recipe, None),
        entry("app/present.bb", "present", YoctoPackageKind::Recipe, None),
    ];
    let retained = &manifest[3..];
    publish(pool, &claim_next(&test).await, FIRST, DIGEST, &manifest).await;

    let mut tx = pool.begin().await.expect("begin batch referrer setup");
    let same_batch = projected_package_id(&mut tx, project, "gone-a").await;
    let locked = projected_package_id(&mut tx, project, "locked").await;
    let present_id = projected_package_id(&mut tx, project, "present").await;
    set_devel(&mut tx, same_batch, "gone-z").await;
    sqlx::query(
        "INSERT INTO flags (project_id, package_id, kind, state, position)
         VALUES ($1, $2, 'lock', 'enable', 0)",
    )
    .bind(project)
    .bind(locked)
    .execute(&mut *tx)
    .await
    .expect("lock a package absent from the next manifest");

    let foo = create_project(&mut tx, "Foo").await;
    // Creation order differs from both name order and target grouping.
    let live_referrers = [
        create_referrer(&mut tx, foo, "z-first", "gone-z").await,
        create_referrer(&mut tx, foo, "a-second", "gone-a").await,
        create_referrer(&mut tx, foo, "b-third", "gone-z").await,
    ];
    let for_present = create_referrer(&mut tx, foo, "for-present", "present").await;
    let for_locked = create_referrer(&mut tx, foo, "for-locked", "locked").await;
    let archived_package = create_referrer(&mut tx, foo, "archived", "gone-a").await;
    PgPackages
        .soft_delete(&mut tx, archived_package)
        .await
        .expect("archive a referrer before projection");
    let archived_project = create_project(&mut tx, "Archived").await;
    let archived_owner = create_referrer(&mut tx, archived_project, "live-row", "gone-z").await;
    PgProjects
        .soft_delete(&mut tx, archived_project)
        .await
        .expect("archive a referrer's project before projection");
    // Isolate project liveness from package liveness.
    sqlx::query(
        "UPDATE packages SET deleted_at = NULL, deleted_with_project = false WHERE id = $1",
    )
    .bind(archived_owner)
    .execute(&mut *tx)
    .await
    .expect("seed a live package row under an archived project");
    tx.commit().await.expect("commit batch referrer setup");

    request_sync(pool, project).await;
    let removed = publish(pool, &claim_next(&test).await, NEXT, OTHER_DIGEST, retained).await;
    assert_eq!(
        removed.detached_referrers,
        [
            package_ref("Foo", "z-first"),
            package_ref("Foo", "a-second"),
            package_ref("Foo", "b-third"),
        ],
    );
    assert_eq!(
        live_packages(pool, project).await,
        [
            ("locked".to_owned(), locked),
            ("present".to_owned(), present_id)
        ]
    );

    let mut tx = pool
        .begin()
        .await
        .expect("begin restoring hidden referrers");
    PgProjects
        .undelete(&mut tx, archived_project)
        .await
        .expect("restore the archived owning project");
    for id in [same_batch, archived_package] {
        PgPackages
            .undelete(&mut tx, id)
            .await
            .expect("restore an archived referrer");
    }
    for id in live_referrers
        .into_iter()
        .chain([same_batch, archived_package, archived_owner])
    {
        assert_eq!(
            load_package(&mut tx, id).await.fields.devel_package,
            None,
            "package {id} retained a reference to a removed target"
        );
    }
    for (id, target) in [(for_present, "present"), (for_locked, "locked")] {
        assert_eq!(
            load_package(&mut tx, id).await.fields.devel_package,
            devel_meta(target).fields.devel_package,
            "the reference to retained package {target} changed"
        );
    }
    tx.rollback().await.expect("discard diagnostic restores");
    test.close().await;
}

#[tokio::test]
async fn replace_meta_waits_for_projection_and_rejects_archived_target() {
    let (test, claim, foo_zlib) = prepare_zlib_removal().await;
    let pool = test.db().pool();
    let mut projection = pool.begin().await.expect("begin projection");
    let sha = NEXT.parse().expect("commit SHA");
    let digest = OTHER_DIGEST.parse().expect("manifest SHA");
    let archived = layers::commit(&mut projection, &claim, scan(&sha, &digest, &[]))
        .await
        .expect("remove zlib but hold the projection transaction open");
    assert!(archived.detached_referrers.is_empty());

    let mut writer = pool.begin().await.expect("begin metadata replacement");
    let writer_pid = backend_pid(&mut writer).await;
    let spec = devel_meta("zlib");
    let result = finish_after_blocker_commits(
        projection,
        writer_pid,
        PgPackages.replace_meta(&mut writer, foo_zlib, &spec),
    )
    .await;
    assert!(
        matches!(&result, Err(PackageError::UnknownDevelopmentPackage { project, package })
            if project.as_str() == LAYER_PROJECT && package.as_str() == "zlib"),
        "expected the archived zlib target to be rejected: {result:?}"
    );
    writer
        .rollback()
        .await
        .expect("release the rejected writer");
    test.close().await;
}

#[tokio::test]
async fn projection_waits_for_replace_meta_then_clears_and_reports_the_new_reference() {
    let (test, claim, foo_zlib) = prepare_zlib_removal().await;
    let pool = test.db().pool();
    let mut writer = pool.begin().await.expect("begin metadata replacement");
    set_devel(&mut writer, foo_zlib, "zlib").await;

    let mut projection = pool.begin().await.expect("begin projection");
    let projection_pid = backend_pid(&mut projection).await;
    let sha = NEXT.parse().expect("commit SHA");
    let digest = OTHER_DIGEST.parse().expect("manifest SHA");
    let removed = finish_after_blocker_commits(
        writer,
        projection_pid,
        layers::commit(&mut projection, &claim, scan(&sha, &digest, &[])),
    )
    .await
    .expect("project the removal after the metadata replacement");
    projection.commit().await.expect("publish the removal");
    assert_eq!(removed.detached_referrers, [package_ref("Foo", "zlib")]);
    let mut conn = pool
        .acquire()
        .await
        .expect("read committed package metadata");
    assert_eq!(
        load_package(&mut conn, foo_zlib).await.fields.devel_package,
        None,
        "the reference committed before projection survived"
    );
    drop(conn);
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
    let mut tx = pool.begin().await.expect("begin referrer setup");
    let consumer_project = create_project(&mut tx, "Foo").await;
    let referrer = create_referrer(&mut tx, consumer_project, "consumer", "old").await;
    tx.commit().await.expect("commit the referrer setup");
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
        layers::snapshot_page(
            &mut conn,
            project,
            None,
            PageLimit::new(2).expect("valid page limit"),
        )
        .await
        .expect("history unchanged")
        .items,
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
    assert_eq!(
        load_package(&mut conn, referrer).await,
        devel_meta("old"),
        "the rejected scan must not detach the referrer"
    );
    drop(conn);
    sqlx::query("DROP FUNCTION reject_projection() CASCADE")
        .execute(pool)
        .await
        .expect("disable failure injection");
    let retried = publish(pool, &claim, NEXT, OTHER_DIGEST, &next).await;
    assert_eq!(retried.detached_referrers, [package_ref("Foo", "consumer")]);
    let mut conn = pool.acquire().await.expect("read metadata after retry");
    assert_eq!(
        load_package(&mut conn, referrer).await.fields.devel_package,
        None
    );
    drop(conn);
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
        layers::snapshot_page(
            &mut tx,
            project,
            None,
            PageLimit::new(1).expect("valid page limit"),
        )
        .await
        .expect("read history")
        .items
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
    let first_id = first.snapshot.id;
    let mut conn = pool.acquire().await.expect("read subdir-specific pins");
    assert!(
        layers::by_id(&mut conn, other, first_id)
            .await
            .expect("look up snapshot under another live project")
            .is_none()
    );
    for snapshot in [first.snapshot, second.snapshot] {
        assert_eq!(
            layers::by_id(&mut conn, project, snapshot.id)
                .await
                .expect("look up live snapshot by ID")
                .as_ref(),
            Some(&snapshot)
        );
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
    let mut tx = pool.begin().await.expect("begin project archive");
    PgProjects
        .soft_delete(&mut tx, project)
        .await
        .expect("archive the snapshot's project");
    assert!(
        layers::by_id(&mut tx, project, first_id)
            .await
            .expect("look up snapshot under archived project")
            .is_none()
    );
    let archived_page = layers::snapshot_page(
        &mut tx,
        project,
        None,
        PageLimit::new(1).expect("valid page limit"),
    )
    .await
    .expect("read history under an archived project");
    assert!(archived_page.items.is_empty());
    assert_eq!(archived_page.next_before, None);
    tx.commit().await.expect("commit the project archive");
    test.close().await;
}

#[tokio::test]
async fn referenced_manifests_include_history_and_archives_only_on_the_requested_shard() {
    const ARCHIVED_DIGEST: &str =
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const REMOTE_DIGEST: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    let (test, project) = setup(YoctoRole::Layer, URL).await;
    let pool = test.db().pool();
    let mut tx = pool.begin().await.expect("begin shard fixture");
    let local_shard: i64 = sqlx::query_scalar("SELECT src_shard_id FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&mut *tx)
        .await
        .expect("find local source shard");
    let remote_shard: i64 = sqlx::query_scalar(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url)
         VALUES ('src', 'remote', 'https://remote.invalid', 'https://remote.invalid')
         RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("register remote source shard");
    assert!(
        layers::referenced_manifests(&mut tx, local_shard)
            .await
            .expect("list references before the first scan")
            .is_empty()
    );
    let archived = create_project(&mut tx, "ArchivedLayer").await;
    let remote: i64 = sqlx::query_scalar(
        "INSERT INTO projects (name, src_shard_id, repo_shard_id)
         SELECT 'RemoteLayer', $2, repo_shard_id FROM projects WHERE id = $1 RETURNING id",
    )
    .bind(project)
    .bind(remote_shard)
    .fetch_one(&mut *tx)
    .await
    .expect("create layer project on remote shard");
    for layer in [archived, remote] {
        projects::install_role(&mut tx, layer, YoctoRole::Layer)
            .await
            .expect("install fixture layer role");
    }
    sqlx::query(
        "INSERT INTO yocto_layer_snapshots (project_id, commit_sha, subdir, manifest_sha256)
         VALUES ($1, $3, '', $5), ($1, $4, '', $6), ($2, $3, '', $7)",
    )
    .bind(archived)
    .bind(remote)
    .bind(FIRST)
    .bind(NEXT)
    .bind(ARCHIVED_DIGEST)
    .bind(DIGEST)
    .bind(REMOTE_DIGEST)
    .execute(&mut *tx)
    .await
    .expect("store snapshots in the archived and remote fixtures");
    PgProjects
        .soft_delete(&mut tx, archived)
        .await
        .expect("archive the local fixture project");
    tx.commit().await.expect("commit shard fixture");

    publish(pool, &claim_next(&test).await, FIRST, OTHER_DIGEST, &[]).await;
    request_sync(pool, project).await;
    publish(pool, &claim_next(&test).await, NEXT, DIGEST, &[]).await;

    let mut tx = pool.begin().await.expect("read manifest references");
    assert_eq!(
        layers::referenced_manifests(&mut tx, local_shard)
            .await
            .expect("read sorted, distinct local manifest digests"),
        [DIGEST, OTHER_DIGEST, ARCHIVED_DIGEST]
            .map(|digest| digest.parse::<Sha256>().expect("valid fixture digest"))
    );
    assert_eq!(
        layers::referenced_manifests(&mut tx, remote_shard)
            .await
            .expect("read remote manifest digests without local references"),
        [REMOTE_DIGEST
            .parse::<Sha256>()
            .expect("valid remote digest")]
    );

    // Simulate corrupt stored data while preserving the valid references.
    sqlx::query(
        "ALTER TABLE yocto_layer_snapshots
         DROP CONSTRAINT yocto_layer_snapshots_manifest_sha256_check",
    )
    .execute(&mut *tx)
    .await
    .expect("allow corruption in this transaction");
    sqlx::query(
        "INSERT INTO yocto_layer_snapshots (project_id, commit_sha, subdir, manifest_sha256)
         VALUES ($1, $2, 'other', 'not-a-digest')",
    )
    .bind(project)
    .bind(FIRST)
    .execute(&mut *tx)
    .await
    .expect("store an invalid digest with valid local digests present");
    assert!(matches!(
        layers::referenced_manifests(&mut tx, local_shard).await,
        Err(LayerError::InvalidStoredValue)
    ));
    tx.rollback().await.expect("discard the corrupt fixture");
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

async fn prepare_zlib_removal() -> (TestDb, ScmClaim, i64) {
    let (test, project) = setup(YoctoRole::Layer, URL).await;
    let pool = test.db().pool();
    let manifest = [entry("app/zlib.bb", "zlib", YoctoPackageKind::Recipe, None)];
    publish(pool, &claim_next(&test).await, FIRST, DIGEST, &manifest).await;
    let mut tx = pool.begin().await.expect("begin Foo/zlib setup");
    let consumer_project = create_project(&mut tx, "Foo").await;
    let foo_zlib = create_package(&mut tx, consumer_project, "zlib").await;
    tx.commit().await.expect("commit Foo/zlib setup");
    request_sync(pool, project).await;
    let claim = claim_next(&test).await;
    (test, claim, foo_zlib)
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("read transaction backend ID")
}

async fn finish_after_blocker_commits<T: Debug>(
    mut blocker: PgTransaction<'_>,
    waiter_pid: i32,
    operation: impl Future<Output = T>,
) -> T {
    timeout(LOCK_DEADLINE, async {
        let blocker_pid = backend_pid(&mut blocker).await;
        let mut operation = pin!(operation);
        tokio::select! {
            result = operation.as_mut() => {
                panic!("transaction {waiter_pid} finished without waiting for {blocker_pid}: {result:?}");
            }
            () = async {
                while !sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
                    .bind(blocker_pid)
                    .bind(waiter_pid)
                    .fetch_one(&mut *blocker)
                    .await
                    .expect("inspect projection lock wait")
                {
                    // Each query yields so the waiting operation can drive its connection.
                }
            } => {}
        }
        blocker
            .commit()
            .await
            .expect("commit the blocking transaction");
        operation.await
    })
    .await
    .unwrap_or_else(|_| {
        panic!("transaction {waiter_pid} must wait for the blocker and resume after it commits")
    })
}

async fn create_project(tx: &mut PgTransaction<'_>, name: &str) -> i64 {
    PgProjects
        .create(tx, &name.parse().expect("valid fixture project name"))
        .await
        .expect("create fixture project")
        .id
}

async fn create_package(tx: &mut PgTransaction<'_>, project: i64, name: &str) -> i64 {
    PgPackages
        .create(
            tx,
            project,
            &name.parse().expect("valid fixture package name"),
        )
        .await
        .expect("create fixture package")
        .id
}

async fn create_referrer(
    tx: &mut PgTransaction<'_>,
    project: i64,
    name: &str,
    target: &str,
) -> i64 {
    let id = create_package(tx, project, name).await;
    set_devel(tx, id, target).await;
    id
}

async fn projected_package_id(conn: &mut PgConnection, project: i64, name: &str) -> i64 {
    PgPackages
        .get_by_name(
            conn,
            project,
            &name.parse().expect("valid projected package name"),
        )
        .await
        .expect("read projected package")
        .expect("projected package is live")
        .id
}

fn package_ref(project: &str, package: &str) -> PackageRef {
    PackageRef {
        project: project.parse().expect("valid referrer project name"),
        package: package.parse().expect("valid referrer package name"),
    }
}

fn devel_meta(target: &str) -> PackageMetaSpec {
    PackageMetaSpec {
        fields: PackageFields {
            devel_package: Some(DevelopmentPackage {
                project: LAYER_PROJECT.parse().expect("valid development project"),
                package: target.parse().expect("valid development package"),
            }),
            ..Default::default()
        },
        ..Default::default()
    }
}

async fn set_devel(tx: &mut PgTransaction<'_>, id: i64, target: &str) {
    PgPackages
        .replace_meta(tx, id, &devel_meta(target))
        .await
        .expect("set the projected development target");
}

async fn load_package(conn: &mut PgConnection, id: i64) -> PackageMetaSpec {
    PgPackages
        .load_meta(conn, id)
        .await
        .expect("load package metadata")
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
    let mut tx = test.db().pool().begin().await.expect("begin fixture setup");
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default) VALUES
         ('src', 'source', 'https://src.invalid', 'https://src.invalid', true),
         ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid', true)",
    )
    .execute(&mut *tx)
    .await
    .expect("create fixture shards");
    let project = create_project(&mut tx, LAYER_PROJECT).await;
    tx.commit().await.expect("commit fixture setup");
    (test, project)
}
