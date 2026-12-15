use md5::{Digest as _, Md5 as Md5Hasher};
use obsr_db::source::revisions::{PseudoEntry, RevisionSelector};

use super::*;

#[tokio::test]
async fn release_requires_the_complete_plain_snapshot_for_this_attempt() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_claim(pool, &fixture.plan).await;
    let receipts = receipts(&fixture.plan, &lease);
    let mut trees = prepared_trees(pool, &lease).await;

    assert!(matches!(
        PgTransfers.verify(pool, &lease, &receipts, &[]).await,
        Err(TransferError::InvalidInput)
    ));
    trees[0].attempt -= 1;
    assert!(matches!(
        PgTransfers.verify(pool, &lease, &receipts, &trees).await,
        Err(TransferError::Fenced)
    ));
    trees[0].attempt = lease.attempt;

    let sha256 = std::mem::replace(
        &mut trees[0].files[0].sha256,
        SELECTION.parse().expect("different SHA-256"),
    );
    // This changes the actual content proof without changing its OBS hash.
    assert!(matches!(
        PgTransfers.verify(pool, &lease, &receipts, &trees).await,
        Err(TransferError::InvalidInput)
    ));
    trees[0].files[0].sha256 = sha256;

    let key = trees[0].target_srcmd5.clone();
    trees[0].target_srcmd5 = trees[0].raw_srcmd5.clone();
    assert!(matches!(
        PgTransfers.verify(pool, &lease, &receipts, &trees).await,
        Err(TransferError::InvalidInput)
    ));
    trees[0].target_srcmd5 = key;

    PgTransfers
        .verify(pool, &lease, &receipts, &trees)
        .await
        .expect("verify the complete source snapshot");
    commit(pool, &lease).await.expect("settle the release");
    assert_destination(pool, &lease, &trees[0]).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn release_flattens_a_successful_service_with_a_frozen_link_input() {
    let mut fixture = Fixture::start().await;
    let pool = fixture.pool().clone();
    let source = linked_service(&mut fixture).await;
    let lease = register_and_claim(&pool, &fixture.plan).await;
    let tree = source.receipt(&fixture, &lease);
    PgTransfers
        .verify(
            &pool,
            &lease,
            &receipts(&fixture.plan, &lease),
            std::slice::from_ref(&tree),
        )
        .await
        .expect("verify files bound to the winning build's service result");
    commit(&pool, &lease).await.expect("settle the release");
    assert_destination(&pool, &lease, &tree).await;

    let mut conn = pool.acquire().await.expect("read source and destination");
    let original = PgSources
        .get_tree(&mut conn, tree.source_package_id, &tree.effective_srcmd5)
        .await
        .expect("read effective tree")
        .expect("original proof is retained");
    assert!(original.iter().any(|entry| entry.name() == "/LSERVICE"));
    assert!(original.iter().any(|entry| entry.name() == "/LXSERVICE"));
    let run_count: i64 = sqlx::query_scalar("SELECT count(*) FROM source_service_runs")
        .fetch_one(&mut *conn)
        .await
        .expect("count service runs");
    assert_eq!(run_count, 1, "no destination service run was synthesized");
    drop(conn);
    release_after_purging_job(&fixture, &lease, &tree).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn release_rejects_service_and_link_backpointers_that_do_not_match_the_frozen_input() {
    let mut fixture = Fixture::start().await;
    let pool = fixture.pool().clone();
    let source = linked_service(&mut fixture).await;
    let lease = register_and_claim(&pool, &fixture.plan).await;
    let tree = source.receipt(&fixture, &lease);
    let receipts = receipts(&fixture.plan, &lease);
    let package = fixture.plan.source_package_id;

    sqlx::query(
        "UPDATE source_service_runs SET result = NULL, error = 'verification' WHERE package_id = $1",
    )
    .bind(package)
    .execute(&pool)
    .await
    .expect("simulate a service failure with an otherwise valid result tree");
    assert!(matches!(
        PgTransfers
            .verify(&pool, &lease, &receipts, std::slice::from_ref(&tree))
            .await,
        Err(TransferError::Conflict)
    ));
    sqlx::query("UPDATE source_service_runs SET result = mark, error = NULL WHERE package_id = $1")
        .bind(package)
        .execute(&pool)
        .await
        .expect("restore the successful service proof");

    for (key, marker, original) in [
        (&source.effective, "/LSERVICE", &source.raw),
        (&source.companion, "/LXSERVICE", &source.linked),
        (&source.linked, "/LOCAL", &source.raw),
        (&source.linked, "/LINK", &source.inner),
    ] {
        replace_marker(&pool, package, key, marker, SRCMD5).await;
        assert!(
            matches!(
                PgTransfers
                    .verify(&pool, &lease, &receipts, std::slice::from_ref(&tree))
                    .await,
                Err(TransferError::InvalidInput | TransferError::Conflict)
            ),
            "a wrong {marker} in tree {key} was accepted",
        );
        replace_marker(&pool, package, key, marker, original.as_str()).await;
    }

    assert_no_release_import(&pool, &fixture).await;
    PgTransfers
        .verify(&pool, &lease, &receipts, std::slice::from_ref(&tree))
        .await
        .expect("accept the matched chain");
    replace_marker(&pool, package, &source.linked, "/LINK", SRCMD5).await;
    assert!(matches!(
        commit(&pool, &lease).await,
        Err(TransferError::InvalidInput | TransferError::Conflict)
    ));
    assert_no_release_import(&pool, &fixture).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn release_rejects_a_different_valid_expansion_of_the_same_raw_link() {
    let mut fixture = Fixture::start().await;
    let pool = fixture.pool().clone();
    let package = fixture.plan.source_package_id;
    let raw = PreparedTree::content_digest(&[file("_link")]).expect("actual raw link checksum");
    let old_inner = digest("old linked source");
    let new_inner = digest("new linked source");
    let built = link_key(&old_inner, &raw);
    let newer = link_key(&new_inner, &raw);
    let files = vec![file("app.spec"), file("source.tar.gz")];
    // Both keys even have the same effective manifest; the selected job still
    // proves only the expansion it used, not a newer valid expansion key.
    let mut tx = pool.begin().await.expect("write linked source");
    put_tree(&mut tx, package, &raw, &[TreeEntry::from(&file("_link"))]).await;
    put_expansion(&mut tx, package, &built, &old_inner, &raw, &files).await;
    put_expansion(&mut tx, package, &newer, &new_inner, &raw, &files).await;
    let revision = set_build_source(&mut tx, &fixture, &raw, &built, &files).await;
    tx.commit().await.expect("commit linked source fixture");
    pin_revision(&mut fixture.plan, revision);

    let lease = register_and_claim(&pool, &fixture.plan).await;
    let receipts = receipts(&fixture.plan, &lease);
    let mut tree = prepared_tree(&fixture, &lease, &raw, &newer, &files);
    assert!(matches!(
        PgTransfers
            .verify(&pool, &lease, &receipts, std::slice::from_ref(&tree))
            .await,
        Err(TransferError::Conflict)
    ));
    tree.effective_srcmd5 = built;
    PgTransfers
        .verify(&pool, &lease, &receipts, std::slice::from_ref(&tree))
        .await
        .expect("accept the build's exact expansion");
    commit(&pool, &lease).await.expect("settle the release");
    assert_destination(&pool, &lease, &tree).await;
    fixture.db.close().await;
}

struct LinkedService {
    companion: SrcMd5,
    effective: SrcMd5,
    inner: SrcMd5,
    linked: SrcMd5,
    raw: SrcMd5,
    files: Vec<PreparedFile>,
}

impl LinkedService {
    fn receipt(&self, fixture: &Fixture, lease: &Lease) -> PreparedTree {
        prepared_tree(fixture, lease, &self.raw, &self.effective, &self.files)
    }
}

async fn linked_service(fixture: &mut Fixture) -> LinkedService {
    let package = fixture.plan.source_package_id;
    let mut tx = fixture.pool().begin().await.expect("seed service and link");
    let effective = digest("service mark");
    let raw = digest(&format!(
        "{effective}  /SERVICE\n{MD5}  _link\n{MD5}  _service\n"
    ));
    let inner = digest("linked package tree");
    let linked = link_key(&inner, &raw);
    let companion = digest(&format!("obsr.source-service.input.v1\0{effective}"));
    let raw_entries = [
        TreeEntry::from(&file("_link")),
        TreeEntry::from(&file("_service")),
        pseudo(PseudoEntry::Service, &effective),
    ];
    put_tree(&mut tx, package, &raw, &raw_entries).await;
    put_expansion(
        &mut tx,
        package,
        &linked,
        &inner,
        &raw,
        &[file("_service"), file("app.spec")],
    )
    .await;
    put_tree(
        &mut tx,
        package,
        &companion,
        &[pseudo(PseudoEntry::LxService, &linked)],
    )
    .await;

    let files = vec![
        file("_service:set_version:app.spec"),
        file("_service"),
        file("app.spec"),
    ];
    let mut entries: Vec<_> = files.iter().map(TreeEntry::from).collect();
    entries.extend([
        pseudo(PseudoEntry::LService, &raw),
        pseudo(PseudoEntry::LxService, &linked),
    ]);
    put_tree(&mut tx, package, &effective, &entries).await;
    let revision = set_build_source(&mut tx, fixture, &raw, &effective, &files).await;
    sqlx::query(
        "INSERT INTO source_service_runs
             (package_id, revision_id, mark, plan, project_versions, plan_digest,
              actor, result, finished_at)
         VALUES ($1, $2, $3, '[]', '[]', $4, 'builder', $3, now())",
    )
    .bind(package)
    .bind(revision)
    .bind(effective.as_str())
    .bind(SELECTION)
    .execute(&mut *tx)
    .await
    .expect("store successful source service evidence");
    tx.commit().await.expect("commit service and link fixture");
    pin_revision(&mut fixture.plan, revision);
    LinkedService {
        companion,
        effective,
        inner,
        linked,
        raw,
        files,
    }
}

async fn set_build_source(
    tx: &mut PgTransaction<'_>,
    fixture: &Fixture,
    raw: &SrcMd5,
    effective: &SrcMd5,
    files: &[PreparedFile],
) -> i64 {
    let revision = PgSources
        .insert_revision(
            tx,
            fixture.plan.source_package_id,
            NewRevision {
                rev: Rev::new(2),
                vrev: None,
                srcmd5: raw,
                version: Some("1"),
                user_login: &"builder".parse().expect("source author"),
                comment: None,
                request_id: None,
            },
            Some(Rev::new(1)),
        )
        .await
        .expect("insert raw source revision");
    let verify = PreparedTree::content_digest(files).expect("digest fixture files");
    sqlx::query(
        "UPDATE build_jobs SET rev = '2', srcmd5 = $2, verifymd5 = $3
         WHERE id = (SELECT job_id FROM binaries WHERE id = $1)",
    )
    .bind(fixture.plan.inputs[0].files[0].binary_id)
    .bind(effective.as_str())
    .bind(verify.as_str())
    .execute(&mut **tx)
    .await
    .expect("pin successful build to the prepared input tree");
    revision.id
}

fn pin_revision(plan: &mut TransferPlan, revision: i64) {
    plan.source_revision_id = revision;
    plan.inputs[0].revision_id = revision;
}

fn prepared_tree(
    fixture: &Fixture,
    lease: &Lease,
    raw: &SrcMd5,
    effective: &SrcMd5,
    files: &[PreparedFile],
) -> PreparedTree {
    PreparedTree {
        transfer_id: lease.id,
        attempt: lease.attempt,
        target_project_id: fixture.destination_project,
        target_package: "released-app".parse().expect("release package"),
        expected_package_id: None,
        expected_head_id: None,
        source_package_id: fixture.plan.source_package_id,
        source_revision_id: fixture.plan.source_revision_id,
        raw_srcmd5: raw.clone(),
        effective_srcmd5: effective.clone(),
        target_srcmd5: PreparedTree::content_digest(files).expect("digest fixture files"),
        files: files.to_vec(),
    }
}

async fn release_after_purging_job(fixture: &Fixture, original: &Lease, proof: &PreparedTree) {
    let pool = fixture.pool();
    let first = PgTransfers
        .results(pool, original.id)
        .await
        .expect("read upstream release");
    let first = &first[0];
    let upstream = &fixture.plan.inputs[0];
    let mut tx = pool.begin().await.expect("prepare chained release");
    let (repository_id, project_id): (i64, i64) = sqlx::query_as(
        "INSERT INTO repositories (project_id, name)
         SELECT project_id, 'archive' FROM repositories WHERE id = $1
         RETURNING id, project_id",
    )
    .bind(upstream.repository_id)
    .fetch_one(&mut *tx)
    .await
    .expect("create a separate destination");
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position) VALUES ($1, $2, 0)",
    )
    .bind(repository_id)
    .bind(ARCH)
    .execute(&mut *tx)
    .await
    .expect("configure destination arch");
    sqlx::query(
        "INSERT INTO repository_release_targets (repository_id, position, target_repository_id)
         VALUES ($1, 0, $2)",
    )
    .bind(first.receipt.repository_id)
    .bind(repository_id)
    .execute(&mut *tx)
    .await
    .expect("configure chained release edge");
    sqlx::query("DELETE FROM build_jobs WHERE id = (SELECT job_id FROM binaries WHERE id = $1)")
        .bind(upstream.files[0].binary_id)
        .execute(&mut *tx)
        .await
        .expect("purge the original build job");
    tx.commit()
        .await
        .expect("commit chained release prerequisites");

    let plan = TransferPlan {
        kind: TransferKind::Release,
        source_package_id: first.package_id,
        source_revision_id: first.revision_id,
        actor: fixture.plan.actor.clone(),
        targets: vec![TransferTarget {
            repository_id,
            arch: first.receipt.arch.clone(),
            producer: first.receipt.producer.clone(),
            package_id: None,
            head_id: None,
            generation: 0,
            inputs: vec![0],
            policy_digest: None,
        }],
        inputs: vec![TransferInput {
            package_id: first.package_id,
            revision_id: first.revision_id,
            repository_id: first.receipt.repository_id,
            arch: first.receipt.arch.clone(),
            producer: first.receipt.producer.clone(),
            generation: first.generation,
            files: first.files.clone(),
            selection: upstream.selection.clone(),
        }],
    };
    let lease = register_and_claim(pool, &plan).await;
    let tree = PreparedTree {
        transfer_id: lease.id,
        attempt: lease.attempt,
        target_project_id: project_id,
        target_package: proof.target_package.clone(),
        expected_package_id: None,
        expected_head_id: None,
        source_package_id: first.package_id,
        source_revision_id: first.revision_id,
        raw_srcmd5: proof.target_srcmd5.clone(),
        effective_srcmd5: proof.target_srcmd5.clone(),
        target_srcmd5: proof.target_srcmd5.clone(),
        files: proof.files.clone(),
    };
    PgTransfers
        .verify(pool, &lease, &receipts(&plan, &lease), &[tree])
        .await
        .expect("verify the materialized upstream snapshot");
    commit(pool, &lease)
        .await
        .expect("use the upstream receipt without reading the purged job");
    let chained = PgTransfers
        .results(pool, lease.id)
        .await
        .expect("read chained release");
    assert_eq!(chained.len(), 1);
    assert_snapshot(pool, &chained[0], proof).await;
}

async fn assert_destination(pool: &PgPool, lease: &Lease, tree: &PreparedTree) {
    let targets = PgTransfers
        .results(pool, lease.id)
        .await
        .expect("committed release results");
    assert_eq!(targets.len(), 2, "release to both repositories");
    assert_eq!(targets[0].package_id, targets[1].package_id);
    assert_eq!(targets[0].revision_id, targets[1].revision_id);
    assert_snapshot(pool, &targets[0], tree).await;
}

async fn assert_snapshot(pool: &PgPool, target: &CommittedTarget, tree: &PreparedTree) {
    let mut conn = pool.acquire().await.expect("read destination source tree");
    let head = PgSources
        .get_revision(&mut conn, target.package_id, RevisionSelector::Latest)
        .await
        .expect("read destination head")
        .expect("release committed a destination head");
    assert_eq!(
        head.rev,
        Rev::new(1),
        "the destination base package received exactly one source revision"
    );
    assert_eq!(head.srcmd5, tree.target_srcmd5);
    let entries = PgSources
        .get_tree(&mut conn, target.package_id, &head.srcmd5)
        .await
        .expect("read destination tree")
        .expect("destination tree was registered");
    let mut expected: Vec<_> = tree.files.iter().map(TreeEntry::from).collect();
    expected.sort_unstable_by(|left, right| left.name().cmp(right.name()));
    assert_eq!(
        entries, expected,
        "only the attested real files were registered"
    );
}

async fn put_tree(tx: &mut PgTransaction<'_>, package: i64, key: &SrcMd5, entries: &[TreeEntry]) {
    PgSources
        .put_tree(tx, package, key, entries)
        .await
        .expect("register fixture tree");
}

async fn put_expansion(
    tx: &mut PgTransaction<'_>,
    package: i64,
    key: &SrcMd5,
    inner: &SrcMd5,
    local: &SrcMd5,
    files: &[PreparedFile],
) {
    let mut entries: Vec<_> = files.iter().map(TreeEntry::from).collect();
    entries.extend([
        pseudo(PseudoEntry::Link, inner),
        pseudo(PseudoEntry::Local, local),
    ]);
    put_tree(tx, package, key, &entries).await;
}

async fn replace_marker(pool: &PgPool, package: i64, key: &SrcMd5, marker: &str, value: &str) {
    let modified = sqlx::query(
        "UPDATE source_tree_entries SET md5 = $4
         WHERE package_id = $1 AND srcmd5 = $2 AND name = $3",
    )
    .bind(package)
    .bind(key.as_str())
    .bind(marker)
    .bind(value)
    .execute(pool)
    .await
    .expect("simulate a wrong stored provenance marker");
    assert_eq!(modified.rows_affected(), 1);
}

fn pseudo(kind: PseudoEntry, key: &SrcMd5) -> TreeEntry {
    TreeEntry::Pseudo {
        kind,
        md5: key.as_str().parse().expect("MD5 marker key"),
    }
}

fn file(name: &str) -> PreparedFile {
    PreparedFile {
        name: name.parse().expect("fixture file name"),
        md5: MD5.parse().expect("fixture file MD5"),
        sha256: SHA.parse().expect("fixture file SHA-256"),
        size: 64,
    }
}

fn link_key(inner: &SrcMd5, local: &SrcMd5) -> SrcMd5 {
    digest(&format!("{inner}  /LINK\n{local}  /LOCAL\n"))
}

fn digest(text: &str) -> SrcMd5 {
    format!(
        "{:032x}",
        u128::from_be_bytes(Md5Hasher::digest(text).into())
    )
    .parse()
    .expect("hex MD5 tree key")
}
