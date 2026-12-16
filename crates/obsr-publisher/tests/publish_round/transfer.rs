use std::collections::BTreeSet;
use std::fs;

use anyhow::{Context, Result};
use obsr_db::build::binaries::{BinaryRepository as _, PgBinaries};
use obsr_db::search::query::{Details, PgSearch};
use obsr_db::sign::{PgSigningKeys, SigningKeyRepository as _};
use obsr_db::source::packages::{PackageRepository as _, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository as _, ProjectViewer};
use obsr_model::search::{Page, Predicate, Resource};
use obsr_model::types::{Producer, RepoStateCode};
use serde_json::{Value, json};

use crate::common::{ARM, FIRST, Fixture, PACKAGE, PROJECT, SECOND, X86, verify_metadata};
use crate::unsupported_policy::update_checkpoint;

const BUNDLE: &str = "bundle";
const SIGNING_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const ATTEMPT: i64 = 2;

#[tokio::test]
async fn publishes_two_job_aggregate_only_after_checkpoint_and_exact_receipts() -> Result<()> {
    let f = Fixture::start().await?;
    let expected = f.import_signed(X86, 1).await?;
    f.publisher.publish(f.id, None).await?;
    let previous = f.current()?;
    f.import_signed(ARM, 2).await?;
    update_checkpoint(&f, ARM, |state| state.state = RepoStateCode::Building).await?;

    let target = f.target(X86)?;
    let arm = f.target(ARM)?;
    let mut tx = f.db().pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("fixture project")?;
    let bundle = PgPackages
        .create(&mut tx, project.id, &BUNDLE.parse()?)
        .await?;
    let source = Producer::Package(PACKAGE.parse()?);
    let mut inputs = PgBinaries.list_package(&mut tx, &target, &source).await?;
    inputs.extend(PgBinaries.list_package(&mut tx, &arm, &source).await?);
    let files: Vec<_> = inputs.iter().map(|file| file.file.clone()).collect();
    assert_ne!(files[0].origin, files[1].origin);
    let producer = Producer::Package(BUNDLE.parse()?);
    let settled = PgBinaries
        .replace_package_results(&mut tx, &target, &producer, &files, Some(expected))
        .await?;
    let outputs = PgBinaries.list_package(&mut tx, &target, &producer).await?;
    // Start at the commit boundary, just like the ordinary import fixture.
    let transfer_id: i64 = sqlx::query_scalar(
        "INSERT INTO artifact_transfers
            (operation_key, kind, source_package_id, source_revision_id, plan,
             state, attempt, verified_attempt, finished_at)
         VALUES (sha256('test-aggregate'::bytea), 'aggregate', $1, 1, '{}',
                 'committed', $2, $2, now()) RETURNING id",
    )
    .bind(bundle.id)
    .bind(ATTEMPT)
    .fetch_one(&mut *tx)
    .await?;
    let fingerprint = PgSigningKeys
        .resolve(&mut tx, &project.name)
        .await?
        .context("fixture signing key")?
        .fingerprint;
    let receipt = json!({
        "transfer_id": transfer_id,
        "attempt": ATTEMPT,
        "repository_id": f.id,
        "arch": X86,
        "producer": BUNDLE,
        "signature": {
            "policy_digest": SIGNING_DIGEST,
            "fingerprint": fingerprint,
            "sign_attempt": 3,
        },
        "files": inputs.iter().map(|file| json!({
            "binary_id": file.id, "filename": file.file.filename,
            "sha256": file.file.sha256, "size": file.file.size,
        })).collect::<Vec<_>>(),
        "full": [],
    });
    let manifest: Vec<_> = outputs
        .iter()
        .map(|file| {
            json!({
                "binary_id": file.id, "filename": file.file.filename, "sha256": file.file.sha256,
            })
        })
        .collect();
    sqlx::query(
        "INSERT INTO artifact_transfer_targets
            (transfer_id, position, repository_id, arch, producer, expected_generation,
             receipt, package_id, revision_id, generation, files)
         VALUES ($1, 0, $2, $3, $4, $5, $6, $7, 1, $8, $9)",
    )
    .bind(transfer_id)
    .bind(f.id)
    .bind(X86)
    .bind(BUNDLE)
    .bind(expected)
    .bind(&receipt)
    .bind(bundle.id)
    .bind(settled)
    .bind(json!(manifest))
    .execute(&mut *tx)
    .await?;
    let record =
        async |binary_id: i64, input_binary_id: i64, position: i32, tx: &mut sqlx::PgConnection| {
            sqlx::query(
                "INSERT INTO artifact_transfer_files
                (transfer_id, position, repository_id, arch, producer, generation, binary_id,
                 filename, sha256, size, input_position, input_binary_id, job_id, job_attempt)
             SELECT $1, 0, repository_id, arch, package_name, $2, id, filename, sha256,
                    size, $3, $4, job_id, job_attempt FROM binaries WHERE id = $5",
            )
            .bind(transfer_id)
            .bind(settled)
            .bind(position)
            .bind(input_binary_id)
            .bind(binary_id)
            .execute(tx)
            .await
        };
    record(outputs[0].id, inputs[0].id, 0_i32, &mut tx).await?;
    let checkpoint = PgBinaries
        .update_full_entries(&mut tx, &target, &[], settled)
        .await?;
    tx.commit().await?;

    let bundle_view = f.build(X86).with_file_name(BUNDLE);
    let marker = bundle_view.join(".success-transfer");
    let journal = bundle_view
        .with_file_name(":tmp")
        .join(format!("transfer-{transfer_id}.{ATTEMPT}"));
    fs::create_dir_all(&journal)?;
    f.publisher
        .publish(f.id, None)
        .await
        .expect_err("stale checkpoint");
    assert_eq!(f.current()?, previous);
    update_checkpoint(&f, X86, |state| {
        state.packstatus.packages.clear();
        state.lastcheck = Some(json!({"published_generation": checkpoint}));
    })
    .await?;
    f.publisher
        .publish(f.id, None)
        .await
        .expect_err("armed transfer journal");
    assert_eq!(f.current()?, previous);
    fs::create_dir_all(&bundle_view)?;
    let marker_bytes = |attempt: i64| {
        serde_json::to_vec(&json!({
            "transfer_id": transfer_id, "attempt": attempt, "generation": settled,
        }))
    };
    fs::write(&marker, marker_bytes(ATTEMPT)?)?;
    fs::copy(f.build(X86).join(FIRST), bundle_view.join(FIRST))?;
    fs::copy(f.build(ARM).join(SECOND), bundle_view.join(SECOND))?;
    fs::remove_dir(&journal)?;
    f.publisher
        .publish(f.id, None)
        .await
        .expect_err("second file has no committed evidence");
    assert_eq!(f.current()?, previous);
    assert_eq!(f.snapshots().await?.iter().filter(|s| !s.staged).count(), 1);

    let mut conn = f.db().pool().acquire().await?;
    record(outputs[1].id, inputs[1].id, 1_i32, &mut conn).await?;
    drop(conn);
    fs::write(&marker, marker_bytes(ATTEMPT - 1)?)?;
    f.publisher
        .publish(f.id, None)
        .await
        .expect_err("stale marker cannot authorize the committed files");
    assert_eq!(f.current()?, previous);
    fs::write(&marker, marker_bytes(ATTEMPT)?)?;
    f.publisher.publish(f.id, None).await?;
    let current = f.current()?;
    assert_ne!(current, previous);
    assert_eq!(f.status().await?.inputs[&target.arch], checkpoint);
    let tree = current.join("tree");
    for name in [FIRST, SECOND] {
        assert_eq!(
            fs::read(tree.join("noarch").join(name))?,
            fs::read(bundle_view.join(name))?
        );
    }
    verify_metadata(&tree)?;

    let manifest: Value = serde_json::from_slice(&fs::read(current.join("manifest.json"))?)?;
    let groups = manifest["groups"].as_array().context("sealed groups")?;
    assert_eq!(groups.len(), 2);
    assert_ne!(
        groups[0]["primary"]["transfer"]["job"],
        groups[1]["primary"]["transfer"]["job"]
    );
    for (group, input) in groups.iter().zip(inputs) {
        assert_eq!(group["primary"]["transfer"]["input_binary_id"], input.id);
        assert_eq!(
            group["transfer"]["signature"]["policy_digest"],
            SIGNING_DIGEST
        );
    }
    let search = PgSearch::search(
        &mut *f.db().pool().acquire().await?,
        ProjectViewer::Anonymous,
        Resource::PublishedBinary,
        &Predicate::All,
        Page::default(),
    )
    .await?;
    let files: BTreeSet<_> = search
        .rows
        .iter()
        .filter_map(|row| match &row.details {
            Details::Published {
                filename, package, ..
            } if package.as_deref() == Some(BUNDLE) => filename.strip_prefix("noarch/"),
            _ => None,
        })
        .collect();
    assert_eq!(files, BTreeSet::from([FIRST, SECOND]));
    f.close().await;
    Ok(())
}
