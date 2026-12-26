use std::{
    fs::File,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

use obsr_db::{testing::TestDb, yocto::domains};
use obsr_filestore::{StoreError, Volume, VolumeIdentity, VolumeOptions};
use obsr_model::yocto::YoctoPlanOutput;
use obsr_storage_client::cache::{CacheClass, CacheKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tempfile::TempDir;
use tokio::{io::AsyncReadExt as _, sync::Barrier, task::JoinSet};
use tokio_util::sync::CancellationToken;

use super::{GcOptions, collect_once};
use crate::CacheStore;

const HOUR: Duration = Duration::from_secs(3600);

#[tokio::test]
async fn gc_reclaims_lru_and_only_unreferenced_artifacts_without_changing_build_state() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let (directory, store) = volume().await;
    let mut tx = pool.begin().await.unwrap();
    let parent = domains::create_domain(&mut tx, "parent", Some(100))
        .await
        .unwrap()
        .id;
    let child = domains::create_domain(&mut tx, "child", None)
        .await
        .unwrap()
        .id;
    domains::set_parent(&mut tx, child, Some(parent))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url)
         VALUES ('src', 'source', 'https://src.invalid', 'https://src.invalid'),
                ('repo', 'repo', 'https://repo.invalid', 'https://repo.invalid')",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let repository: i64 = sqlx::query_scalar(
        "WITH project AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             VALUES ('ChildComposition', (SELECT id FROM storage_shards WHERE kind = 'src'),
                     (SELECT id FROM storage_shards WHERE kind = 'repo')) RETURNING id
         ), composition AS (
             INSERT INTO yocto_projects (project_id, role, domain_id)
             SELECT id, 'composition', $1 FROM project RETURNING project_id
         )
         INSERT INTO repositories (project_id, name)
         SELECT project_id, 'machine' FROM composition RETURNING id",
    )
    .bind(child)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO yocto_targets (repository_id, arch) VALUES ($1, 'x86_64')")
        .bind(repository)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
         VALUES ($1, 'x86_64', repeat('f', 64), '{}')",
    )
    .bind(repository)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hashequiv_unihashes (domain_id, method, taskhash, unihash, last_used_at)
         VALUES ($1, 'method', 'stale', 'unique', '-infinity'),
                ($1, 'method', 'current', 'unique', 'infinity')",
    )
    .bind(parent)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO yocto_pr_values (domain_id, version, pkgarch, checksum, value)
         VALUES ($1, '1.0', 'x86_64', 'input', 3)",
    )
    .bind(parent)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let now = SystemTime::now();
    let old = now - 2 * HOUR;
    let root = directory.path();
    let filename = "git2_example.invalid.demo.tar.gz";
    let plan_bytes = compress_plan(&plan_doc(json!([
        {"filename": "nested/referenced.tar", "source_uri": "https://example.invalid/archive.tar"},
        {"filename": filename, "source_uri": "git://example.invalid/demo;protocol=https"}
    ])));
    let digest = hex::encode(Sha256::digest(&plan_bytes));
    let plan = record_plan(pool, repository, 1, &digest).await;
    sqlx::query(
        "INSERT INTO yocto_unit_results (
             repository_id, arch, unit, plan_id, job_id, job_attempt,
             expected_signature, actual_signature, status, last_success_signature
         ) VALUES ($1, 'x86_64', 'demo', $2, 200, 0,
                   repeat('a', 64), repeat('a', 64), 'succeeded', repeat('a', 64))",
    )
    .bind(repository)
    .bind(plan)
    .execute(pool)
    .await
    .unwrap();

    let oldest = put(
        &store,
        root,
        parent,
        CacheClass::Sstate,
        "oldest",
        &[1; 12],
        old - 2 * HOUR,
    )
    .await;
    let older = put(
        &store,
        root,
        parent,
        CacheClass::Sstate,
        "older",
        &[2; 14],
        old - HOUR,
    )
    .await;
    let newest = put(
        &store,
        root,
        parent,
        CacheClass::Sstate,
        "newest",
        &[3; 35],
        old,
    )
    .await;
    let lease = put(
        &store,
        root,
        parent,
        CacheClass::Sstate,
        "leased",
        &[4; 30],
        old - 3 * HOUR,
    )
    .await;
    store.get(&lease, Some(now + HOUR)).await.unwrap();
    let download_class = CacheClass::Download;
    let referenced = put(
        &store,
        root,
        parent,
        download_class,
        "nested/referenced.tar",
        b"used",
        old,
    )
    .await;
    let unreferenced = put(
        &store,
        root,
        parent,
        download_class,
        "unused.tar",
        b"unused",
        old,
    )
    .await;
    let young = put(
        &store,
        root,
        parent,
        download_class,
        "young.tar",
        b"new",
        now,
    )
    .await;
    let mut versions = Vec::new();
    for (generation, revision, bytes) in [
        (10, "a".repeat(40), &b"first SCM mirror"[..]),
        (11, "b".repeat(40), &b"second SCM mirror"[..]),
    ] {
        let document = plan_doc(json!([{
            "filename": filename,
            "source_uri": "git://example.invalid/demo;protocol=https",
            "revisions": [{"revision": revision, "branch": "main"}],
        }]));
        let bytes_plan = compress_plan(&document);
        let plan: YoctoPlanOutput = serde_json::from_value(document).unwrap();
        let download = plan
            .download_objects()
            .unwrap()
            .into_values()
            .next()
            .unwrap();
        let version = put(
            &store,
            root,
            parent,
            download_class,
            download.object_path.as_str(),
            bytes,
            old,
        )
        .await;
        versions.push(version);
        let digest = hex::encode(Sha256::digest(&bytes_plan));
        record_plan(pool, repository, generation, &digest).await;
        put(
            &store,
            root,
            child,
            CacheClass::Plan,
            &format!("{digest}.json.zst"),
            &bytes_plan,
            old,
        )
        .await;
    }
    let retained_plan = put(
        &store,
        root,
        child,
        CacheClass::Plan,
        &format!("{digest}.json.zst"),
        &plan_bytes,
        old,
    )
    .await;
    let retained_attribution = put(
        &store,
        root,
        child,
        CacheClass::Attribution,
        &format!("{digest}/layers/demo.bb"),
        b"attrs",
        old,
    )
    .await;
    let unused_digest = "2".repeat(64);
    let unused_plan = put(
        &store,
        root,
        child,
        CacheClass::Plan,
        &format!("{unused_digest}.json.zst"),
        b"orphan",
        old,
    )
    .await;
    let unused_attribution = put(
        &store,
        root,
        child,
        CacheClass::Attribution,
        &format!("{unused_digest}/layers/demo.bb"),
        b"orphan",
        old,
    )
    .await;
    let young_plan = put(
        &store,
        root,
        child,
        CacheClass::Plan,
        &format!("{}.json.zst", "3".repeat(64)),
        b"new",
        now,
    )
    .await;

    let options = GcOptions {
        download_retention: Some(HOUR),
        plan_grace: HOUR,
        batch: 1,
        ..GcOptions::default()
    };
    let shutdown = CancellationToken::new();
    store.initialize_usage().await.unwrap();
    let build_state = recorded_build_state(pool).await;
    collect_once(&store, pool, &options, &shutdown)
        .await
        .unwrap();
    for key in [
        &oldest,
        &older,
        &unreferenced,
        &unused_plan,
        &unused_attribution,
    ] {
        assert_missing(&store, key).await;
    }
    for key in [
        &newest,
        &lease,
        &referenced,
        &young,
        &retained_plan,
        &retained_attribution,
        &young_plan,
    ]
    .into_iter()
    .chain(&versions)
    {
        assert!(store.get_untouched(key).await.is_ok(), "{key:?}");
    }
    assert_eq!(store.usage(parent, CacheClass::Sstate).bytes, 65);
    assert_eq!(recorded_build_state(pool).await, build_state);
    let bindings: Vec<String> =
        sqlx::query_scalar("SELECT taskhash FROM hashequiv_unihashes ORDER BY taskhash")
            .fetch_all(pool)
            .await
            .unwrap();
    assert_eq!(bindings, ["current"]);
    concurrent_cache_io(&store, root, pool, &options, &shutdown).await;

    sqlx::query("DELETE FROM yocto_plans WHERE repository_id = $1 AND generation = 10")
        .bind(repository)
        .execute(pool)
        .await
        .unwrap();
    collect_once(&store, pool, &options, &shutdown)
        .await
        .unwrap();
    assert_missing(&store, &versions[0]).await;
    assert!(store.get_untouched(&versions[1]).await.is_ok());
    assert!(store.get_untouched(&referenced).await.is_ok());

    // Unlike a pre-versioning plan, a malformed versioned plan does not have
    // enough information to conclude that any versioned object is unreferenced.
    let malformed = compress_plan(&plan_doc(json!([{
        "filename": filename,
        "source_uri": "git://example.invalid/demo;protocol=https",
        "revisions": [{"revision": "\n", "branch": "main"}],
    }])));
    let malformed_digest = hex::encode(Sha256::digest(&malformed));
    record_plan(pool, repository, 12, &malformed_digest).await;
    put(
        &store,
        root,
        child,
        CacheClass::Plan,
        &format!("{malformed_digest}.json.zst"),
        &malformed,
        old,
    )
    .await;
    let stale = put(
        &store,
        root,
        parent,
        download_class,
        versions[0].path().as_str(),
        b"archive",
        old,
    )
    .await;
    collect_once(&store, pool, &options, &shutdown)
        .await
        .unwrap();
    assert!(store.get_untouched(&stale).await.is_ok());
    sqlx::query("DELETE FROM yocto_plans WHERE repository_id = $1 AND generation = 12")
        .bind(repository)
        .execute(pool)
        .await
        .unwrap();

    // A newly retained child blob that cannot be read must protect the
    // parent's stale downloads, not just the child's own copies.
    record_plan(pool, repository, 2, &"0".repeat(64)).await;
    collect_once(&store, pool, &options, &shutdown)
        .await
        .unwrap();
    assert!(store.get_untouched(&stale).await.is_ok());

    // Present but malformed zstd/JSON is also unknown, not an empty reference set.
    let corrupt = b"not a compressed plan";
    let corrupt_digest = hex::encode(Sha256::digest(corrupt));
    record_plan(pool, repository, 3, &corrupt_digest).await;
    put(
        &store,
        root,
        child,
        CacheClass::Plan,
        &format!("{corrupt_digest}.json.zst"),
        corrupt,
        old,
    )
    .await;
    sqlx::query("DELETE FROM yocto_plans WHERE repository_id = $1 AND generation = 2")
        .bind(repository)
        .execute(pool)
        .await
        .unwrap();
    collect_once(&store, pool, &options, &shutdown)
        .await
        .unwrap();
    assert!(store.get_untouched(&stale).await.is_ok());

    // A lost volume cannot invalidate previously recorded build state or PR.
    let (_empty, empty) = volume().await;
    empty.initialize_usage().await.unwrap();
    let build_state = recorded_build_state(pool).await;
    collect_once(&empty, pool, &options, &shutdown)
        .await
        .unwrap();
    assert_eq!(recorded_build_state(pool).await, build_state);
    db.close().await;
}

async fn concurrent_cache_io(
    store: &CacheStore,
    root: &Path,
    pool: &PgPool,
    options: &GcOptions,
    shutdown: &CancellationToken,
) {
    let domain = domains::create_domain(&mut pool.acquire().await.unwrap(), "race", Some(100))
        .await
        .unwrap()
        .id;
    const BODY: &[u8] = &[7; 100];
    let key = put(
        store,
        root,
        domain,
        CacheClass::Sstate,
        "concurrent",
        BODY,
        SystemTime::now() - 2 * HOUR,
    )
    .await;
    let barrier = Arc::new(Barrier::new(65));
    let mut tasks = JoinSet::new();
    for index in 0..64 {
        let barrier = Arc::clone(&barrier);
        let store = store.clone();
        let key = key.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            if index % 2 == 0 {
                let mut writer = store.stage().await.unwrap();
                writer.write_chunk(BODY).await.unwrap();
                store.publish(writer, &key, None).await.unwrap();
            } else {
                match store.get(&key, None).await {
                    Ok(object) => {
                        let mut body = Vec::new();
                        object
                            .file
                            .take(object.metadata.size)
                            .read_to_end(&mut body)
                            .await
                            .unwrap();
                        assert_eq!(body, BODY);
                        assert_eq!(
                            object.metadata.sha256.as_str(),
                            hex::encode(Sha256::digest(BODY))
                        );
                    }
                    Err(StoreError::NotFound) => {}
                    Err(error) => panic!("concurrent GET failed: {error}"),
                }
            }
        });
    }
    barrier.wait().await;
    collect_once(store, pool, options, shutdown).await.unwrap();
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}

async fn volume() -> (TempDir, CacheStore) {
    let directory = tempfile::tempdir().unwrap();
    let volume = Volume::open(
        directory.path(),
        VolumeIdentity::new("cache", "test"),
        VolumeOptions::default(),
    )
    .await
    .unwrap();
    (directory, CacheStore::new(volume))
}

async fn put(
    store: &CacheStore,
    root: &Path,
    domain: i64,
    class: CacheClass,
    path: &str,
    bytes: &[u8],
    mtime: SystemTime,
) -> CacheKey {
    let key = CacheKey::new(domain, class, path).unwrap();
    let mut writer = store.stage().await.unwrap();
    writer.write_chunk(bytes).await.unwrap();
    store.publish(writer, &key, None).await.unwrap();
    let hash = hex::encode(Sha256::digest(path.as_bytes()));
    let file = root.join(format!(
        "objects/{domain}/{}/{}/{hash}",
        class.as_str(),
        &hash[..2]
    ));
    File::open(file).unwrap().set_modified(mtime).unwrap();
    key
}

async fn assert_missing(store: &CacheStore, key: &CacheKey) {
    assert!(
        matches!(store.get_untouched(key).await, Err(StoreError::NotFound)),
        "{key:?}"
    );
}

fn plan_doc(downloads: Value) -> Value {
    json!({
        "schema_version": 1,
        "units": [{
            "unit": "demo", "pn": "demo", "kind": "recipe", "layer": "DemoLayer",
            "recipe_path": "recipes/demo.bb", "signature": "a".repeat(64),
            "downloads": downloads
        }]
    })
}

fn compress_plan(doc: &Value) -> Vec<u8> {
    compress_to_vec(
        serde_json::to_vec(doc).unwrap().as_slice(),
        CompressionLevel::Fastest,
    )
}

async fn record_plan(pool: &PgPool, repository: i64, generation: i64, digest: &str) -> i64 {
    sqlx::query_scalar(
        "WITH task AS (
             INSERT INTO yocto_tasks (
                 kind, context_id, repository_id, arch, state, max_attempts, attempt, generation, settled_at
             )
             SELECT 'plan', id, repository_id, arch, 'succeeded', 1, 1, $2, 0
             FROM yocto_contexts WHERE repository_id = $1
             RETURNING id, context_id, repository_id, arch, generation, settled_at
         )
         INSERT INTO yocto_plans (
             context_id, repository_id, arch, epoch, generation, settled_at, task_id, blob_sha256
         )
         SELECT context_id, repository_id, arch, 1, generation, settled_at, id, $3 FROM task
         RETURNING id",
    )
    .bind(repository)
    .bind(generation)
    .bind(digest)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn recorded_build_state(pool: &PgPool) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object(
             'results', (SELECT jsonb_agg(to_jsonb(r)) FROM yocto_unit_results r),
             'plans', (SELECT jsonb_agg(to_jsonb(p) ORDER BY id) FROM yocto_plans p),
             'tasks', (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM yocto_tasks t),
             'pr', (SELECT jsonb_agg(to_jsonb(p)) FROM yocto_pr_values p)
         )",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}
