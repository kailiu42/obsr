#![cfg(feature = "testing")]

#[path = "transfers/arch.rs"]
mod arch;
#[path = "transfers/evidence.rs"]
mod evidence;
#[path = "transfers/full.rs"]
mod full;
#[path = "transfers/guards.rs"]
mod guards;
#[path = "transfers/prepared.rs"]
mod prepared;
#[path = "transfers/provenance.rs"]
mod provenance;
#[path = "transfers/settlement.rs"]
mod settlement;
#[path = "transfers/views.rs"]
mod views;

use std::collections::BTreeSet;
use std::time::Duration;

use obsr_db::build::Target;
use obsr_db::build::binaries::{
    BinaryDeps, BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage, BinaryRepository, FullChange,
    FullEntry, PgBinaries,
};
use obsr_db::build::transfers::{
    CommittedTarget, InputFile, Lease, OutputFile, PgTransfers, PreparedFile, PreparedTree,
    Receipt, Selection, Signature, TargetSelection, Transfer, TransferError, TransferInput,
    TransferPlan, TransferTarget,
};
use obsr_db::pool::{Db, DbOptions};
use obsr_db::publish::{PgPublishedRepos, PublishInputs, PublishedRepoRepository};
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::revisions::{
    NewRevision, PgSources, RevisionSelector, SourceRepository, TreeEntry,
};
use obsr_db::testing::TestDb;
use obsr_model::types::{
    Attempt, FileName, JobId, Producer, Rev, Sha256, SrcMd5, TransferKind, TransferState,
};
use serde_json::{Value, json};
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;

const ARCH: &str = "x86_64";
const SRCMD5: &str = "0123456789abcdef0123456789abcdef";
const MD5: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SELECTION: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const TARGET_SIGNER: &str = "9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C";
const RPM: &str = "app-1-1.noarch.rpm";
const FULL_NAME: &str = "app.rpm";
const ATTEMPT: i32 = 1;
const SIZE: u64 = 1024;
const LEASE_SECONDS: i32 = 60;
const WAIT: Duration = Duration::from_secs(5);

struct Fixture {
    db: TestDb,
    plan: TransferPlan,
    destination_project: i64,
}

impl Fixture {
    async fn start() -> Self {
        Self::start_in("Release").await
    }

    async fn start_in(destination: &str) -> Self {
        let db = TestDb::start().await;
        let mut tx = db.db().pool().begin().await.expect("begin fixture");
        let (package, shard, source_repo, destination_project, standard, updates): (
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = sqlx::query_as(
            "WITH shards AS (
                 INSERT INTO storage_shards (kind, name, internal_url, external_url)
                 VALUES ('src', 'sources', 'https://src.test', 'https://src.test'),
                        ('repo', 'results', 'https://repo.test', 'https://repo.test')
                 RETURNING id, kind
             ), projects AS (
                 INSERT INTO projects (name, src_shard_id, repo_shard_id)
                 SELECT name, s.id, r.id FROM shards s CROSS JOIN shards r
                 CROSS JOIN (VALUES ('Build'), ($1::text)) names(name)
                 WHERE s.kind = 'src' AND r.kind = 'repo' RETURNING id, name
             ), repos AS (
                 INSERT INTO repositories (project_id, name)
                 SELECT p.id, r.name FROM projects p JOIN
                     (VALUES ('Build', 'staging'), ($1, 'standard'), ($1, 'updates'))
                     r(project, name) ON r.project = p.name
                 ORDER BY r.name
                 RETURNING id, name
             ), arches AS (
                 INSERT INTO repository_architectures (repository_id, arch, position)
                 SELECT id, 'x86_64', 0 FROM repos
             ), package AS (
                 INSERT INTO packages (project_id, name, releasename)
                 SELECT id, 'app', 'released-app' FROM projects WHERE name = 'Build' RETURNING id
             ), releases AS (
                 INSERT INTO repository_release_targets (repository_id, position, target_repository_id)
                 SELECT s.id, CASE WHEN t.name = 'standard' THEN 0 ELSE 1 END, t.id
                 FROM repos s CROSS JOIN repos t WHERE s.name = 'staging' AND t.name <> 'staging'
             )
             SELECT package.id, shards.id, s.id, p.id, a.id, b.id
             FROM package, shards, projects p, repos s, repos a, repos b
             WHERE shards.kind = 'repo' AND p.name = $1 AND s.name = 'staging'
                   AND a.name = 'standard' AND b.name = 'updates'",
        )
        .bind(destination)
        .fetch_one(&mut *tx)
        .await
        .expect("create a source and two manual release destinations");

        let revision = seed_revision(&mut tx, package, "app.spec").await;
        let manifest = json!([{"name": RPM, "size": SIZE, "sha256": SHA, "md5": MD5}]);
        let job: i64 = sqlx::query_scalar(
            "INSERT INTO build_jobs (
                 repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, rev, versrel,
                 bcnt, buildinfo, epoch, state, attempt, result, finished_at,
                 manifest, manifest_digest, committed_lease_id, committed_at
             ) VALUES (
                 $1, 'x86_64', 'app:extras', $2, 'job', $3, '1', '1-1', 1, '<buildinfo/>', 1,
                 'done', $4, 'succeeded', now(), $5, sha256('fixture'::bytea),
                 nextval('build_job_lease_seq'), now()
             ) RETURNING id",
        )
        .bind(source_repo)
        .bind(shard)
        .bind(SRCMD5)
        .bind(ATTEMPT)
        .bind(manifest)
        .fetch_one(&mut *tx)
        .await
        .expect("store a successful imported build with a committed manifest");
        let producer = "app:extras".parse().expect("valid build producer");
        let origin = BinaryOrigin::Job {
            id: JobId::new(job),
            attempt: Attempt::new(u32::try_from(ATTEMPT).expect("positive job attempt")),
        };
        let file = rpm(RPM, origin);
        let (generation, binary_id) =
            index(&mut tx, source_repo, &producer, &file, FULL_NAME).await;
        seed_provenance(&mut tx, package, &[binary_id]).await;
        tx.commit().await.expect("commit fixture");

        let plan = TransferPlan {
            kind: TransferKind::Release,
            source_package_id: package,
            source_revision_id: revision,
            actor: "maintainer".parse().expect("valid actor"),
            inputs: vec![TransferInput {
                package_id: package,
                revision_id: revision,
                repository_id: source_repo,
                arch: target(source_repo).arch,
                producer: "app:extras".parse().expect("valid input producer"),
                generation,
                files: vec![InputFile {
                    binary_id,
                    filename: file.filename,
                    sha256: file.sha256,
                }],
                selection: SELECTION.parse().expect("valid selection digest"),
            }],
            targets: [standard, updates]
                .into_iter()
                .map(|repository_id| TransferTarget {
                    repository_id,
                    arch: target(repository_id).arch,
                    producer: "released-app:extras"
                        .parse()
                        .expect("valid release producer"),
                    package_id: None,
                    head_id: None,
                    generation: 0,
                    inputs: vec![0],
                    policy_digest: None,
                })
                .collect(),
        };
        Self {
            db,
            plan,
            destination_project,
        }
    }

    fn pool(&self) -> &PgPool {
        self.db.db().pool()
    }

    async fn release_snapshot(&self) -> TransferPlan {
        let mut plan = self.plan.clone();
        let mut conn = self
            .pool()
            .acquire()
            .await
            .expect("read destination snapshot");
        let package_id = PgPackages
            .get_by_name(
                &mut conn,
                self.destination_project,
                &"released-app".parse().expect("valid release package name"),
            )
            .await
            .expect("look up live release package")
            .map(|package| package.id);
        let head_id = match package_id {
            Some(package) => PgSources
                .get_revision(&mut conn, package, RevisionSelector::Latest)
                .await
                .expect("look up release package HEAD")
                .map(|revision| revision.id),
            None => None,
        };
        for destination in &mut plan.targets {
            destination.package_id = package_id;
            destination.head_id = head_id;
            destination.generation = PgBinaries
                .full_generation(&mut conn, &target(destination.repository_id))
                .await
                .expect("read destination :full generation");
        }
        plan
    }
}

fn target(repository_id: i64) -> Target {
    Target {
        repository_id,
        arch: ARCH.parse().expect("valid build architecture"),
    }
}

fn rpm(filename: &str, origin: BinaryOrigin) -> BinaryFile {
    BinaryFile {
        filename: filename.parse().expect("valid RPM filename"),
        kind: BinaryKind::Package(Box::new(BinaryPackage {
            name: "app".to_owned(),
            epoch: 0,
            version: "1".to_owned(),
            release: "1".to_owned(),
            arch: "noarch".parse().expect("valid RPM architecture"),
            hdrmd5: MD5.parse().expect("valid header digest"),
            deps: BinaryDeps::default(),
        })),
        sha256: SHA.parse().expect("valid binary digest"),
        size: SIZE,
        mtime: OffsetDateTime::UNIX_EPOCH,
        origin,
    }
}

async fn seed_revision(tx: &mut PgTransaction<'_>, package: i64, filename: &str) -> i64 {
    let previous_rev = PgSources
        .lock_for_commit(tx, package)
        .await
        .expect("lock fixture package")
        .map_or(0, |head| head.rev.get());
    let srcmd5 = SRCMD5.parse().expect("valid source tree digest");
    PgSources
        .put_tree(
            tx,
            package,
            &srcmd5,
            &[TreeEntry::File {
                name: filename.parse().expect("valid source filename"),
                md5: MD5.parse().expect("valid source file MD5"),
                sha256: SHA.parse().expect("valid source file SHA"),
                size: 64,
            }],
        )
        .await
        .expect("store source tree");
    PgSources
        .insert_revision(
            tx,
            package,
            NewRevision {
                rev: Rev::new(previous_rev + 1),
                vrev: None,
                srcmd5: &srcmd5,
                version: Some("1"),
                user_login: &"builder".parse().expect("valid source author"),
                comment: None,
                request_id: None,
            },
            None,
        )
        .await
        .expect("commit source revision")
        .id
}

async fn index(
    tx: &mut PgTransaction<'_>,
    repository_id: i64,
    producer: &Producer,
    file: &BinaryFile,
    full_name: &str,
) -> (i64, i64) {
    let target = target(repository_id);
    let generation = PgBinaries
        .replace_package_results(tx, &target, producer, std::slice::from_ref(file), None)
        .await
        .expect("index fixture binary");
    let binary_id = PgBinaries
        .find_file(tx, &target, producer, &file.filename)
        .await
        .expect("look up fixture binary")
        .expect("fixture binary exists")
        .id;
    let generation = PgBinaries
        .update_full_entries(
            tx,
            &target,
            &[FullChange::Select(FullEntry {
                name: full_name.parse().expect("valid full name"),
                binary_id,
            })],
            generation,
        )
        .await
        .expect("select fixture binary for :full");
    (generation, binary_id)
}

async fn seed_provenance(tx: &mut PgTransaction<'_>, package_id: i64, binary_ids: &[i64]) {
    sqlx::query(
        "WITH producers AS (
             INSERT INTO build_job_producers (job_id, package_id)
             SELECT DISTINCT job_id, $2 FROM binaries WHERE id = ANY($1)
         )
         INSERT INTO binary_provenance (
             binary_id, repository_id, arch, producer, package_id, job_id, job_attempt, sha256, size
         )
         SELECT id, repository_id, arch, package_name, $2, job_id, job_attempt, sha256, size
         FROM binaries WHERE id = ANY($1)",
    )
    .bind(binary_ids)
    .bind(package_id)
    .execute(&mut **tx)
    .await
    .expect("attest the exact outputs of fixture builds");
}

fn receipts(plan: &TransferPlan, lease: &Lease) -> Vec<Receipt> {
    let file = &plan.inputs[0].files[0];
    let mut receipts: Vec<_> = plan
        .targets
        .iter()
        .map(|target| Receipt {
            transfer_id: lease.id,
            attempt: lease.attempt,
            repository_id: target.repository_id,
            arch: target.arch.clone(),
            producer: target.producer.clone(),
            signature: None,
            files: vec![OutputFile {
                binary_id: file.binary_id,
                filename: file.filename.clone(),
                sha256: file.sha256.clone(),
                size: SIZE,
            }],
            full: vec![Selection::Output {
                name: FULL_NAME.parse().expect("valid selection name"),
                filename: file.filename.clone(),
            }],
        })
        .collect();
    receipts.sort_by_key(|receipt| receipt.repository_id);
    receipts
}

async fn register_and_claim(pool: &PgPool, plan: &TransferPlan) -> Lease {
    let transfer = register(pool, plan.clone())
        .await
        .expect("register the transfer");
    PgTransfers
        .claim(pool, transfer.id, "worker", LEASE_SECONDS)
        .await
        .expect("claim the transfer")
}

async fn register_and_verify(pool: &PgPool, plan: &TransferPlan) -> Lease {
    let lease = register_and_claim(pool, plan).await;
    verify(pool, &lease, &receipts(plan, &lease))
        .await
        .expect("verify every target");
    lease
}

async fn register(pool: &PgPool, plan: TransferPlan) -> Result<Transfer, TransferError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let frozen = PgTransfers
        .freeze(&mut tx, &plan, TargetSelection::All)
        .await?;
    tx.commit().await?;
    PgTransfers.register(pool, plan, frozen, Value::Null).await
}

async fn prepared_trees(pool: &PgPool, lease: &Lease) -> Vec<PreparedTree> {
    let transfer = PgTransfers
        .get(pool, lease.id)
        .await
        .expect("load verified fixture plan");
    let plan = transfer.plan;
    if plan.kind == TransferKind::Aggregate {
        return Vec::new();
    }
    let raw_srcmd5: SrcMd5 = SRCMD5.parse().expect("valid source digest");
    let mut conn = pool.acquire().await.expect("read fixture source");
    let files: Vec<_> = PgSources
        .get_tree(&mut conn, plan.source_package_id, &raw_srcmd5)
        .await
        .expect("read source tree")
        .expect("fixture source tree exists")
        .into_iter()
        .map(|entry| {
            let TreeEntry::File {
                name,
                md5,
                sha256,
                size,
            } = entry
            else {
                panic!("ordinary tree fixture contains a virtual entry");
            };
            PreparedFile {
                name,
                md5,
                sha256,
                size,
            }
        })
        .collect();
    let target_srcmd5 = PreparedTree::content_digest(&files).expect("hash fixture source tree");
    let mut seen = BTreeSet::new();
    let mut trees = Vec::new();
    for target in plan.targets {
        let target_project_id: i64 =
            sqlx::query_scalar("SELECT project_id FROM repositories WHERE id = $1")
                .bind(target.repository_id)
                .fetch_one(&mut *conn)
                .await
                .expect("get destination project");
        if seen.insert(target_project_id) {
            trees.push(PreparedTree {
                transfer_id: lease.id,
                attempt: lease.attempt,
                target_project_id,
                target_package: "released-app".parse().expect("valid release package name"),
                expected_package_id: target.package_id,
                expected_head_id: target.head_id,
                source_package_id: plan.source_package_id,
                source_revision_id: plan.source_revision_id,
                raw_srcmd5: raw_srcmd5.clone(),
                effective_srcmd5: raw_srcmd5.clone(),
                target_srcmd5: target_srcmd5.clone(),
                files: files.clone(),
            });
        }
    }
    trees
}

async fn verify(pool: &PgPool, lease: &Lease, receipts: &[Receipt]) -> Result<(), TransferError> {
    let trees = prepared_trees(pool, lease).await;
    PgTransfers.verify(pool, lease, receipts, &trees).await
}

async fn commit(pool: &PgPool, lease: &Lease) -> Result<(), TransferError> {
    PgTransfers
        .commit_checked(pool, lease, async |_, _, _| Ok(()))
        .await
        .map(|_| ())
}

async fn require_target_signing(fixture: &mut Fixture) {
    let pool = fixture.pool().clone();
    let mut tx = pool.begin().await.expect("begin target signing setup");
    PgSigningKeys
        .create_or_replace(
            &mut tx,
            Some(fixture.destination_project),
            &NewSigningKey {
                fingerprint: TARGET_SIGNER,
                algorithm: "RSA",
                key_size: 4096,
                user_id: "release signing fixture",
                public_key: "fixture public key",
                ssl_certificate: None,
                expires_at: None,
            },
            &WrappedSecret::new("fixture-kek".to_owned(), vec![1]),
        )
        .await
        .expect("install destination project's signing key");
    tx.commit().await.expect("commit target signing key");

    let mut tx = pool.begin().await.expect("begin signing preflight");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .expect("use a consistent signing preflight snapshot");
    let frozen = PgTransfers
        .freeze(&mut tx, &fixture.plan, TargetSelection::All)
        .await
        .expect("resolve destination signing policy");
    tx.commit().await.expect("close signing preflight");
    for target in &mut fixture.plan.targets {
        target.policy_digest = Some(
            frozen
                .policy_digest(target)
                .expect("required signing")
                .clone(),
        );
    }
}

async fn event_payloads(pool: &PgPool, kind: &str) -> Vec<(i16, Value)> {
    sqlx::query_as("SELECT version, payload FROM events WHERE kind = $1 ORDER BY id")
        .bind(kind)
        .fetch_all(pool)
        .await
        .expect("read committed events")
}

#[tokio::test]
async fn concurrent_registration_canonicalizes_targets_but_rejects_a_conflicting_payload() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let mut reversed = fixture.plan.clone();
    reversed.targets.reverse();
    let (left, right) = tokio::join!(
        register(pool, fixture.plan.clone()),
        register(pool, reversed),
    );
    let first = left.expect("register release");
    assert_eq!(right.expect("replay reordered targets").id, first.id);
    assert_eq!(first.state, TransferState::Preparing);

    let mut changed = fixture.plan.clone();
    changed.actor = "another-maintainer".parse().expect("valid actor");
    assert!(matches!(
        register(pool, changed).await,
        Err(TransferError::Conflict)
    ));
    assert_eq!(
        PgTransfers
            .get(pool, first.id)
            .await
            .expect("load accepted plan")
            .plan
            .actor,
        fixture.plan.actor
    );
    let mut duplicate = fixture.plan.clone();
    duplicate.targets.push(fixture.plan.targets[0].clone());
    assert!(matches!(
        register(pool, duplicate).await,
        Err(TransferError::InvalidInput)
    ));
    let lease = PgTransfers
        .claim(pool, first.id, "worker", LEASE_SECONDS)
        .await
        .expect("claim accepted release");
    PgTransfers
        .abort(pool, &lease)
        .await
        .expect("abort release");
    assert_eq!(
        PgTransfers
            .get(pool, first.id)
            .await
            .expect("read abort")
            .state,
        TransferState::Aborted
    );
    assert!(
        PgTransfers
            .recover(pool, 10)
            .await
            .expect("scan for recovery")
            .is_empty()
    );
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}

#[tokio::test]
async fn aggregate_imports_an_upstream_build_without_becoming_a_release() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let mut plan = fixture.plan.clone();
    let mut tx = pool.begin().await.expect("begin aggregate fixture");
    let package: i64 = sqlx::query_scalar(
        "INSERT INTO packages (project_id, name) VALUES ($1, 'bundle') RETURNING id",
    )
    .bind(fixture.destination_project)
    .fetch_one(&mut *tx)
    .await
    .expect("create aggregate definition package");
    let revision = seed_revision(&mut tx, package, "_aggregate").await;
    sqlx::query("DELETE FROM repository_release_targets")
        .execute(&mut *tx)
        .await
        .expect("aggregate uses no manual edges");
    sqlx::query(
        "INSERT INTO aggregate_inputs (
             revision_id, repository_id, arch, position, source_repository_id, source_arch,
             source_package, binaries, no_sources, no_updateinfo, resign
         ) VALUES ($1, $2, 'x86_64', 0, $3, 'x86_64', $4, ARRAY[]::text[], false, false, NULL)",
    )
    .bind(revision)
    .bind(plan.targets[0].repository_id)
    .bind(plan.inputs[0].repository_id)
    .bind(plan.inputs[0].producer.as_str())
    .execute(&mut *tx)
    .await
    .expect("configure exact upstream flavor");
    tx.commit().await.expect("commit aggregate definition");
    plan.kind = TransferKind::Aggregate;
    plan.source_package_id = package;
    plan.source_revision_id = revision;
    plan.targets.truncate(1);
    let destination = &mut plan.targets[0];
    destination.producer = "bundle".parse().expect("valid aggregate producer");
    destination.package_id = Some(package);
    destination.head_id = Some(revision);

    let lease = register_and_verify(pool, &plan).await;
    sqlx::query("UPDATE aggregate_inputs SET source_package = 'app:other' WHERE revision_id = $1")
        .bind(revision)
        .execute(pool)
        .await
        .expect("change the upstream flavor after preflight");
    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));
    sqlx::query("UPDATE aggregate_inputs SET source_package = $1 WHERE revision_id = $2")
        .bind(plan.inputs[0].producer.as_str())
        .bind(revision)
        .execute(pool)
        .await
        .expect("configure the exact upstream flavor");
    commit(pool, &lease).await.expect("import aggregate files");
    let results = PgTransfers
        .results(pool, lease.id)
        .await
        .expect("read committed aggregate targets");
    let mut conn = pool.acquire().await.expect("read imported aggregate");
    let history = PgSources
        .history(&mut conn, package)
        .await
        .expect("read aggregate definition history");
    assert_eq!(
        history.iter().map(|row| row.id).collect::<Vec<_>>(),
        [revision]
    );
    assert_imported(&mut conn, &plan, &receipts(&plan, &lease), &results).await;
    assert_eq!(
        (results[0].package_id, results[0].revision_id),
        (package, revision)
    );
    drop(conn);
    for package in [package, plan.inputs[0].package_id] {
        assert!(
            PgTransfers
                .released(pool, package)
                .await
                .expect("read release history")
                .is_empty()
        );
    }
    let events = event_payloads(pool, "artifact.transferred").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1["kind"], json!("aggregate"));
    fixture.db.close().await;
}

#[tokio::test]
async fn competing_claims_and_recovery_fence_the_old_owner_and_receipts() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let transfer = register(pool, fixture.plan.clone())
        .await
        .expect("register recoverable release");
    assert_eq!(
        PgTransfers
            .recover(pool, 1)
            .await
            .expect("find unclaimed work"),
        [transfer.id]
    );
    let prior = match tokio::join!(
        PgTransfers.claim(pool, transfer.id, "one", LEASE_SECONDS),
        PgTransfers.claim(pool, transfer.id, "two", LEASE_SECONDS),
    ) {
        (Ok(winner), Err(TransferError::Fenced)) | (Err(TransferError::Fenced), Ok(winner)) => {
            winner
        }
        other => panic!("expected exactly one active owner, got {other:?}"),
    };
    let mut impostor = prior.clone();
    impostor.owner = "impostor".to_owned();
    assert!(matches!(
        PgTransfers.renew(pool, &impostor, LEASE_SECONDS).await,
        Err(TransferError::Fenced)
    ));
    PgTransfers
        .renew(pool, &prior, LEASE_SECONDS)
        .await
        .expect("renew active lease");
    let old_receipts = receipts(&fixture.plan, &prior);
    assert!(
        matches!(
            verify(pool, &prior, &old_receipts[..1]).await,
            Err(TransferError::InvalidInput)
        ),
        "one target's receipt cannot verify a two-target transfer"
    );
    let mut foreign = old_receipts.clone();
    foreign[1].transfer_id += 1;
    assert!(
        matches!(
            verify(pool, &prior, &foreign).await,
            Err(TransferError::Fenced)
        ),
        "receipts from another transfer cannot verify this transfer"
    );
    verify(pool, &prior, &old_receipts)
        .await
        .expect("verify the first attempt");
    assert!(
        PgTransfers
            .recover(pool, 1)
            .await
            .expect("scan active leases")
            .is_empty()
    );
    assert_no_release_import(pool, &fixture).await;
    sqlx::query("UPDATE artifact_transfers SET lease_until = '-infinity' WHERE id = $1")
        .bind(transfer.id)
        .execute(pool)
        .await
        .expect("expire the first worker without sleeping");

    let restarted = Db::connect(&DbOptions::new(fixture.db.url()))
        .await
        .expect("open a fresh worker pool");
    let pool = restarted.pool();
    assert_eq!(
        PgTransfers
            .recover(pool, 1)
            .await
            .expect("find expired work"),
        [transfer.id]
    );
    let next = PgTransfers
        .claim(pool, transfer.id, "restart", LEASE_SECONDS)
        .await
        .expect("take over expired work");
    assert_eq!(next.attempt, prior.attempt + 1);
    for result in [
        PgTransfers.renew(pool, &prior, LEASE_SECONDS).await,
        verify(pool, &prior, &old_receipts).await,
        commit(pool, &prior).await,
        PgTransfers.abort(pool, &prior).await,
    ] {
        assert!(matches!(result, Err(TransferError::Fenced)), "{result:?}");
    }
    assert!(
        matches!(
            verify(pool, &next, &old_receipts).await,
            Err(TransferError::Fenced)
        ),
        "the new owner cannot reuse old receipts"
    );
    assert!(
        commit(pool, &next).await.is_err(),
        "previously verified work must be verified again after takeover"
    );
    verify(pool, &next, &receipts(&fixture.plan, &next))
        .await
        .expect("verify the new attempt");
    commit(pool, &next).await.expect("commit recovered work");
    PgTransfers
        .commit_checked(pool, &next, async |_, _, _| Err(TransferError::Conflict))
        .await
        .expect("replay after losing reply");
    let released = PgTransfers
        .released(pool, fixture.plan.source_package_id)
        .await
        .expect("load committed release history");
    assert_eq!(
        released.iter().map(|row| row.id).collect::<Vec<_>>(),
        [transfer.id]
    );
    assert_eq!(released[0].attempt, next.attempt);
    assert_eq!(event_payloads(pool, "artifact.transferred").await.len(), 1);
    assert_eq!(event_payloads(pool, "repo.finished").await.len(), 2);
    assert!(
        PgTransfers
            .recover(pool, 1)
            .await
            .expect("skip committed work")
            .is_empty()
    );
    restarted.pool().close().await;
    fixture.db.close().await;
}

#[tokio::test]
async fn renewal_checks_expiry_after_waiting_for_the_transfer_row() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_verify(pool, &fixture.plan).await;
    let mut lock = pool.begin().await.expect("begin competing transaction");
    let locker_pid: i32 = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM artifact_transfers WHERE id = $1 FOR UPDATE",
    )
    .bind(lease.id)
    .fetch_one(&mut *lock)
    .await
    .expect("lock the transfer before renewal");
    let worker = tokio::spawn({
        let pool = pool.clone();
        let lease = lease.clone();
        async move { PgTransfers.renew(&pool, &lease, LEASE_SECONDS).await }
    });
    tokio::time::timeout(WAIT, async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                     SELECT FROM pg_stat_activity
                     WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))
                 )",
            )
            .bind(locker_pid)
            .fetch_one(pool)
            .await
            .expect("inspect the blocked renewal");
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("renewal reached the row lock");
    // Set the deadline after renewal started but before it can acquire the lock.
    sqlx::query("UPDATE artifact_transfers SET lease_until = clock_timestamp() WHERE id = $1")
        .bind(lease.id)
        .execute(&mut *lock)
        .await
        .expect("expire the lease while renewal is blocked");
    lock.commit().await.expect("unblock renewal");
    let result = tokio::time::timeout(WAIT, worker)
        .await
        .expect("renewal completes")
        .expect("renewal task did not panic");
    assert!(matches!(result, Err(TransferError::Fenced)), "{result:?}");
    fixture.db.close().await;
}

#[tokio::test]
async fn aborted_target_conflict_allows_one_concurrent_replan() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_verify(pool, &fixture.plan).await;
    let second = &fixture.plan.targets[1];
    let mut tx = pool.begin().await.expect("begin concurrent target update");
    let newer_target = PgBinaries
        .update_full_entries(
            &mut tx,
            &target(second.repository_id),
            &[],
            second.generation,
        )
        .await
        .expect("advance second target generation");
    tx.commit().await.expect("commit concurrent target update");
    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));
    assert_no_release_import(pool, &fixture).await;
    PgTransfers
        .abort(pool, &lease)
        .await
        .expect("abort stale target plan");

    let mut updated = fixture.plan.clone();
    updated.targets[1].generation = newer_target;
    let (a, b) = tokio::join!(
        register(pool, updated.clone()),
        register(pool, updated.clone()),
    );
    let retry = a.expect("register with refreshed generation");
    assert_ne!(retry.id, lease.id);
    assert_eq!(retry.id, b.expect("join concurrent retry").id);
    assert_eq!(
        PgTransfers
            .get(pool, lease.id)
            .await
            .expect("retain history")
            .state,
        TransferState::Aborted
    );
    let retry_lease = register_and_verify(pool, &updated).await;
    let (first, second) = tokio::join!(commit(pool, &retry_lease), commit(pool, &retry_lease),);
    first.expect("commit replan");
    second.expect("replay concurrent commit");
    let transferred = event_payloads(pool, "artifact.transferred").await.len();
    assert_eq!(transferred, 1);
    assert_eq!(event_payloads(pool, "repo.finished").await.len(), 2);
    assert_eq!(
        register(pool, updated)
            .await
            .expect("deduplicate success")
            .id,
        retry.id
    );
    let stale = register(pool, fixture.plan.clone())
        .await
        .expect("register the old snapshot again after abort");
    assert_ne!(stale.id, lease.id);
    assert_ne!(stale.id, retry.id);
    assert_eq!(stale.state, TransferState::Preparing);
    let stale_lease = PgTransfers
        .claim(pool, stale.id, "worker", LEASE_SECONDS)
        .await
        .expect("claim stale registration");
    verify(pool, &stale_lease, &receipts(&stale.plan, &stale_lease))
        .await
        .expect("verify receipts for the old snapshot");
    assert!(matches!(
        commit(pool, &stale_lease).await,
        Err(TransferError::Conflict)
    ));
    assert_eq!(
        event_payloads(pool, "artifact.transferred").await.len(),
        transferred,
        "settling the stale snapshot must not emit a release event"
    );
    fixture.db.close().await;
}

#[tokio::test]
async fn release_after_destination_change_registers_a_new_operation_once() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();

    let initial = register_and_verify(pool, &fixture.plan).await;
    commit(pool, &initial)
        .await
        .expect("commit initial release");
    let (package, initial_head) = assert_released_once(pool, &fixture.plan, &initial, &[]).await;

    let mut tx = pool.begin().await.expect("begin destination source edit");
    let edited_head = seed_revision(&mut tx, package, "edited.spec").await;
    tx.commit().await.expect("commit destination source edit");

    let refreshed = fixture.release_snapshot().await;
    let (left, right) = tokio::join!(register(pool, refreshed.clone()), register(pool, refreshed));
    let after_edit = left.expect("register with the edited destination HEAD");
    let duplicate = right.expect("join the concurrent registration");
    assert_ne!(after_edit.id, initial.id);
    assert_eq!(after_edit.state, TransferState::Preparing);
    assert_eq!(duplicate.id, after_edit.id);
    let edited = PgTransfers
        .claim(pool, after_edit.id, "worker", LEASE_SECONDS)
        .await
        .expect("claim release after destination edit");
    verify(pool, &edited, &receipts(&after_edit.plan, &edited))
        .await
        .expect("verify release after destination edit");
    let (first, second) = tokio::join!(commit(pool, &edited), commit(pool, &edited));
    first.expect("commit release after destination edit");
    second.expect("replay concurrent commit");
    let (edited_package, released_head) = assert_released_once(
        pool,
        &after_edit.plan,
        &edited,
        &[initial_head, edited_head],
    )
    .await;
    assert_eq!(edited_package, package);

    let wiped_target = target(after_edit.plan.targets[0].repository_id);
    let full_name: FileName = FULL_NAME.parse().expect("valid full name");
    let mut tx = pool.begin().await.expect("begin destination :full wipe");
    let generation = PgBinaries
        .full_generation(&mut tx, &wiped_target)
        .await
        .expect("read generation before wipe");
    PgBinaries
        .update_full_entries(
            &mut tx,
            &wiped_target,
            &[FullChange::Remove(full_name.clone())],
            generation,
        )
        .await
        .expect("wipe destination :full selection");
    assert!(
        PgBinaries
            .resolve_full(&mut tx, &wiped_target, &[full_name])
            .await
            .expect("read wiped :full")
            .is_empty(),
        "the destination selection must be removed before re-release"
    );
    tx.commit().await.expect("commit destination :full wipe");

    let after_wipe = fixture.release_snapshot().await;
    let wiped = register_and_verify(pool, &after_wipe).await;
    assert_ne!(wiped.id, edited.id);
    commit(pool, &wiped)
        .await
        .expect("commit release after wipe");
    let (wiped_package, _) = assert_released_once(
        pool,
        &after_wipe,
        &wiped,
        &[initial_head, edited_head, released_head],
    )
    .await;
    assert_eq!(wiped_package, package);

    let mut tx = pool.begin().await.expect("begin target deletion");
    PgPackages
        .soft_delete(&mut tx, package)
        .await
        .expect("archive the destination package");
    tx.commit().await.expect("commit target deletion");

    let after_deletion = fixture.release_snapshot().await;
    let recreated = register_and_verify(pool, &after_deletion).await;
    assert_ne!(recreated.id, wiped.id);
    commit(pool, &recreated)
        .await
        .expect("recreate the deleted destination by releasing");
    let (recreated_package, _) = assert_released_once(pool, &after_deletion, &recreated, &[]).await;
    assert_ne!(recreated_package, package);
    assert_eq!(event_payloads(pool, "artifact.transferred").await.len(), 4);
    fixture.db.close().await;
}

async fn assert_released_once(
    pool: &PgPool,
    plan: &TransferPlan,
    lease: &Lease,
    prior_revisions: &[i64],
) -> (i64, i64) {
    let replay = register(pool, plan.clone())
        .await
        .expect("replay the unchanged release");
    assert_eq!(
        (replay.id, replay.state),
        (lease.id, TransferState::Committed)
    );

    let results = PgTransfers
        .results(pool, lease.id)
        .await
        .expect("read committed release");
    let mut conn = pool.acquire().await.expect("inspect released targets");
    assert_imported(&mut conn, plan, &receipts(plan, lease), &results).await;
    let CommittedTarget {
        package_id,
        revision_id,
        ..
    } = *results.first().expect("release must commit a destination");
    assert!(
        results
            .iter()
            .all(|result| (result.package_id, result.revision_id) == (package_id, revision_id)),
        "both repositories must share one release revision"
    );
    let history = PgSources
        .history(&mut conn, package_id)
        .await
        .expect("read destination history");
    assert!(
        history
            .iter()
            .map(|revision| revision.id)
            .eq(prior_revisions.iter().copied().chain([revision_id])),
        "expected exactly one release after {prior_revisions:?}, got {history:?}"
    );
    (package_id, revision_id)
}

#[tokio::test]
async fn commit_rejects_stale_input_generation() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_verify(pool, &fixture.plan).await;
    let input = &fixture.plan.inputs[0];
    let mut tx = pool.begin().await.expect("begin concurrent input update");
    PgBinaries
        .update_full_entries(&mut tx, &target(input.repository_id), &[], input.generation)
        .await
        .expect("advance input generation");
    tx.commit().await.expect("commit concurrent input update");
    assert!(matches!(
        commit(pool, &lease).await,
        Err(TransferError::Conflict)
    ));
    assert_no_release_import(pool, &fixture).await;
    fixture.db.close().await;
}

async fn assert_no_release_import(pool: &PgPool, fixture: &Fixture) {
    let unpublished: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT FROM packages WHERE project_id = $1 AND name = 'released-app')
                AND NOT EXISTS (
                    SELECT FROM source_revisions r JOIN packages p ON p.id = r.package_id
                    WHERE p.project_id = $1
                )
                AND NOT EXISTS (SELECT FROM binaries WHERE repository_id IN ($2, $3))
                AND NOT EXISTS (SELECT FROM binary_full_entries WHERE repository_id IN ($2, $3))",
    )
    .bind(fixture.destination_project)
    .bind(fixture.plan.targets[0].repository_id)
    .bind(fixture.plan.targets[1].repository_id)
    .fetch_one(pool)
    .await
    .expect("inspect destination source and binary indexes");
    assert!(
        unpublished,
        "the release wrote destination source or binary state"
    );
    assert!(
        PgTransfers
            .released(pool, fixture.plan.source_package_id)
            .await
            .expect("read release history")
            .is_empty()
    );
    assert!(
        event_payloads(pool, "artifact.transferred")
            .await
            .is_empty()
    );
    assert!(event_payloads(pool, "repo.finished").await.is_empty());
    assert!(
        event_payloads(pool, "source.changed")
            .await
            .iter()
            .all(|(_, payload)| payload["package"] != "released-app"),
        "failed settlement must not publish a destination source change"
    );
}

#[tokio::test]
async fn second_publish_intent_failure_rolls_back_every_target_and_can_be_retried() {
    let fixture = Fixture::start().await;
    let pool = fixture.pool();
    let lease = register_and_verify(pool, &fixture.plan).await;
    sqlx::query(
        "ALTER TABLE events ADD CONSTRAINT reject_updates_handoff
         CHECK (kind <> 'repo.finished' OR payload->>'repository' <> 'updates')",
    )
    .execute(pool)
    .await
    .expect("reject one destination's outbox insert");
    let error = commit(pool, &lease)
        .await
        .expect_err("the rejected intent must fail the entire commit");
    assert!(
        matches!(
            &error,
            TransferError::Database(error)
                if error.as_database_error().and_then(|db| db.constraint()) == Some("reject_updates_handoff")
        ),
        "{error:?}"
    );
    assert_no_release_import(pool, &fixture).await;
    assert_eq!(
        PgTransfers
            .get(pool, lease.id)
            .await
            .expect("read retryable state")
            .state,
        TransferState::Verified
    );
    assert!(
        PgTransfers
            .results(pool, lease.id)
            .await
            .expect("read results after rollback")
            .is_empty()
    );

    sqlx::query("ALTER TABLE events DROP CONSTRAINT reject_updates_handoff")
        .execute(pool)
        .await
        .expect("restore the outbox");
    commit(pool, &lease)
        .await
        .expect("retry unchanged receipts");
    let results = PgTransfers
        .results(pool, lease.id)
        .await
        .expect("read committed release targets");
    let mut conn = pool.acquire().await.expect("read both released targets");
    assert_imported(
        &mut conn,
        &fixture.plan,
        &receipts(&fixture.plan, &lease),
        &results,
    )
    .await;
    let package: i64 = sqlx::query_scalar(
        "SELECT id FROM packages WHERE project_id = $1 AND name = 'released-app'",
    )
    .bind(fixture.destination_project)
    .fetch_one(&mut *conn)
    .await
    .expect("read the destination source package");
    let history = PgSources
        .history(&mut conn, package)
        .await
        .expect("read release revisions");
    assert_eq!(
        history.len(),
        1,
        "two repositories must share one release revision"
    );
    let source_digest = SRCMD5.parse().expect("valid fixture source checksum");
    for result in &results {
        assert_eq!(
            (result.package_id, result.revision_id),
            (package, history[0].id)
        );
    }
    assert_eq!(
        PgSources
            .get_tree(&mut conn, package, &history[0].srcmd5)
            .await
            .expect("load released tree"),
        PgSources
            .get_tree(&mut conn, fixture.plan.source_package_id, &source_digest)
            .await
            .expect("load input tree")
    );
    drop(conn);
    assert_eq!(event_payloads(pool, "artifact.transferred").await.len(), 1);
    assert_eq!(event_payloads(pool, "repo.finished").await.len(), 2);

    let first = &results[0];
    let mut tx = pool.begin().await.expect("begin subsequent import");
    PgBinaries
        .replace_package_results(
            &mut tx,
            &target(first.receipt.repository_id),
            &Producer::Package(first.receipt.producer.clone()),
            &[],
            Some(first.generation),
        )
        .await
        .expect("replace the live index after release");
    tx.commit().await.expect("commit removal of old binaries");
    let after = PgTransfers
        .results(pool, lease.id)
        .await
        .expect("read history after superseding the release");
    assert_eq!(after[0].files, first.files);
    assert_eq!(after[0].receipt, first.receipt);
    fixture.db.close().await;
}

async fn assert_imported(
    conn: &mut sqlx::PgConnection,
    plan: &TransferPlan,
    receipts: &[Receipt],
    results: &[CommittedTarget],
) {
    let input = &plan.inputs[0];
    let mut input_rows = PgBinaries
        .resolve_full(
            conn,
            &target(input.repository_id),
            &[FULL_NAME.parse().expect("full name")],
        )
        .await
        .expect("read the original build selection");
    let expected = input_rows
        .pop()
        .expect("the input selection exists")
        .binary
        .file;
    assert_eq!(results.len(), plan.targets.len());
    for (result, receipt) in results.iter().zip(receipts) {
        let destination = plan
            .targets
            .iter()
            .find(|destination| destination.repository_id == receipt.repository_id)
            .expect("destination exists in plan");
        assert_eq!(&result.receipt, receipt);
        let target = target(destination.repository_id);
        let rows = PgBinaries
            .resolve_full(conn, &target, &[FULL_NAME.parse().expect("full name")])
            .await
            .expect("read destination :full");
        assert_eq!(
            rows.len(),
            1,
            "destination {} lacks the transferred selection",
            target.repository_id
        );
        let binary = &rows[0].binary;
        assert_eq!(binary.package.as_package(), Some(&destination.producer));
        assert_eq!(binary.file.filename, receipt.files[0].filename);
        assert_eq!(binary.file.sha256, receipt.files[0].sha256);
        assert_eq!(binary.file.size, receipt.files[0].size);
        assert_eq!(binary.file.origin, expected.origin);
        assert_ne!(binary.id, input.files[0].binary_id);
        assert_eq!(
            result.files,
            [InputFile {
                binary_id: binary.id,
                filename: binary.file.filename.clone(),
                sha256: binary.file.sha256.clone(),
            }]
        );
        let generation = PgBinaries
            .full_generation(conn, &target)
            .await
            .expect("read imported generation");
        assert!(generation > destination.generation);
        assert_eq!(result.generation, generation);
    }
}

#[tokio::test]
async fn release_preserves_volatile_uploads_and_fences_publication_by_snapshot_generation() {
    let mut fixture = Fixture::start().await;
    let first = fixture.plan.targets[0].repository_id;
    let second = fixture.plan.targets[1].repository_id;
    let upload = rpm("upload-1-1.noarch.rpm", BinaryOrigin::Upload);
    let mut tx = fixture.pool().begin().await.expect("begin upload fixture");
    let (uploaded_generation, upload_id) =
        index(&mut tx, first, &Producer::Volatile, &upload, "uploaded.rpm").await;
    tx.commit().await.expect("commit volatile upload");
    fixture.plan.targets[0].generation = uploaded_generation;
    require_target_signing(&mut fixture).await;
    let pool = fixture.pool();
    let lease = register_and_claim(pool, &fixture.plan).await;
    let mut signed = receipts(&fixture.plan, &lease);
    assert!(matches!(
        verify(pool, &lease, &signed).await,
        Err(TransferError::InvalidInput)
    ));
    for (rpm_receipt, target) in signed.iter_mut().zip(&fixture.plan.targets) {
        rpm_receipt.signature = Some(Signature {
            policy_digest: target
                .policy_digest
                .clone()
                .expect("target requires signing"),
            fingerprint: TARGET_SIGNER.to_owned(),
            sign_attempt: 1,
            signed_outputs: None,
        });
        rpm_receipt.files[0].sha256 = SELECTION.parse().expect("valid signed RPM digest");
    }
    verify(pool, &lease, &signed)
        .await
        .expect("verify legacy RPM re-signing without a signed output manifest");

    let mut tx = pool
        .begin()
        .await
        .expect("publish snapshot after verification");
    let publishing = PgPublishedRepos
        .begin(&mut tx, first)
        .await
        .expect("start publication");
    let publication_generation = PgPublishedRepos
        .switch_snapshot(
            &mut tx,
            first,
            publishing,
            "snapshot-before-transfer",
            &PublishInputs::from([(target(first).arch, uploaded_generation)]),
            false,
        )
        .await
        .expect("serve existing snapshot");
    let before = PgPublishedRepos
        .get(&mut tx, first)
        .await
        .expect("read existing publication");
    tx.commit().await.expect("commit the serving pointer");

    commit(pool, &lease).await.expect("commit release");
    let results = PgTransfers
        .results(pool, lease.id)
        .await
        .expect("read committed signed targets");
    let mut conn = pool
        .acquire()
        .await
        .expect("read release and publication state");
    assert_imported(&mut conn, &fixture.plan, &signed, &results).await;
    let uploads = PgBinaries
        .resolve_full(
            &mut conn,
            &target(first),
            &["uploaded.rpm".parse().expect("full name")],
        )
        .await
        .expect("read volatile selection");
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0].binary.id, upload_id);
    assert_eq!(uploads[0].binary.package, Producer::Volatile);
    assert_eq!(uploads[0].binary.file, upload);
    assert_eq!(
        PgPublishedRepos
            .get(&mut conn, first)
            .await
            .expect("read serving pointer"),
        before
    );
    assert!(
        PgPublishedRepos
            .get(&mut conn, second)
            .await
            .expect("read other publication")
            .is_none()
    );
    assert_ne!(
        PgBinaries
            .full_generation(&mut conn, &target(first))
            .await
            .expect("read index generation"),
        publication_generation
    );
    drop(conn);

    let mut requests = event_payloads(pool, "repo.finished").await;
    requests.sort_by_key(|(_, payload)| payload["repository_id"].as_i64());
    let mut expected = [
        (
            2_i16,
            json!({
                "project": "Release", "repository": "standard", "arch": ARCH,
                "repository_id": first, "publication_generation": publication_generation,
            }),
        ),
        (
            2_i16,
            json!({
                "project": "Release", "repository": "updates", "arch": ARCH,
                "repository_id": second, "publication_generation": null,
            }),
        ),
    ];
    expected.sort_by_key(|(_, payload)| payload["repository_id"].as_i64());
    assert_eq!(requests, expected);
    fixture.db.close().await;
}
