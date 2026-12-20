//! Exercise the real signer, import, publication and public download boundary together.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use obsr_db::build::SchedulerEpoch;
use obsr_db::build::binaries::{BinaryRepository as _, PgBinaries};
use obsr_db::build::prpa_state::{
    PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository as _, PrpaStateUpdate,
};
use obsr_db::leader::LeaderElector;
use obsr_db::sign::{PgSigningKeys, SigningKeyRepository as _};
use obsr_db::source::projects::{PgProjects, ProjectRepository as _};
use obsr_filestore::PublishArea;
use obsr_model::types::{PackageCode, RepoStateCode};
use obsr_publisher::Publisher;
use obsr_storage_client::sign::openpgp::verify_binary_detached;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tower::ServiceExt as _;

use super::{ARCH, Fixture, PROJECT};
use crate::build_fixture::hex;

const NAME: &str = "widget-1-1-x86_64.pkg.tar.gz";
const PACKAGE: &[u8] =
    include_bytes!("../../../../obsr-repostore/tests/data/widget-1-1-x86_64.pkg.tar.gz");

async fn checkpoint(f: &Fixture) -> Result<i64> {
    let db = f.db.db();
    let leader = LeaderElector::new(db)
        .acquire(
            &SchedulerEpoch::election_name(&f.build.target.arch),
            "arch-publish",
        )
        .await?
        .context("acquire scheduler leadership")?;
    let mut tx = db.pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("project")?;
    let meta = PgProjects.load_meta(&mut tx, project.id).await?;
    let key = PgSigningKeys
        .resolve(&mut tx, &project.name)
        .await?
        .context("active signing key")?;
    let mut policy = json!({
        "architectures": { (ARCH): {
            "access": true, "assetsurl": [], "binarydownload": true, "packages": {},
            "patterntype": [], "publish": true, "publishfilter": [], "publishflags": [],
            "registryurl": [], "repotype": [], "repourl": [], "sourceaccess": true
        }},
        "format": {"binary": "arch", "recipe": "arch", "repository": "arch"},
        "key": {
            "created_at_us": key.created_at.unix_timestamp_nanos() / 1000,
            "expires_at_us": key.expires_at.map(|at| at.unix_timestamp_nanos() / 1000),
            "fingerprint": key.fingerprint.to_ascii_lowercase(), "id": key.id, "valid": true
        },
        "title": meta.fields.title, "version": 1
    });
    policy.sort_all_objects();
    let digest = hex(&Sha256::digest(serde_json::to_vec(&policy)?));
    let generation = PgBinaries.full_generation(&mut tx, &f.build.target).await?;
    PgPrpaState
        .store_if_changed(
            &mut tx,
            &SchedulerEpoch {
                arch: f.build.target.arch.clone(),
                epoch: leader.epoch(),
            },
            &f.build.target,
            &PrpaStateUpdate {
                state: RepoStateCode::Finished,
                details: None,
                dirty: false,
                packstatus: PackStatusSnapshot {
                    format: 1,
                    packages: BTreeMap::from([(
                        f.build.package.clone(),
                        PackageStatus {
                            code: PackageCode::Succeeded,
                            details: None,
                        },
                    )]),
                },
                lastcheck: Some(json!({
                    "published_generation": generation, "publication_policy": policy,
                    "policy_digest": digest
                })),
            },
        )
        .await?;
    tx.commit().await?;
    Ok(project.repo_shard_id)
}

async fn download(f: &Fixture, name: &str) -> Result<Vec<u8>> {
    let request = Request::get(format!(
        "/repositories/Test:/Signing/standard/{ARCH}/{name}"
    ))
    .body(Body::empty())?;
    let response = f.store.router().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::OK, "{name}");
    Ok(to_bytes(response.into_body(), 1024 * 1024).await?.to_vec())
}

#[tokio::test]
async fn arch_downloads_verify_against_the_original_project_key() -> Result<()> {
    let f = Fixture::start().await?;
    let signer = f.signer("arch", [0x41; 32]).await?;
    let key = signer.admin.create_key(PROJECT, None).await?;
    let job = f.queue(&[(NAME, PACKAGE)]).await?;
    f.run_executor(&signer.client, job).await?;
    f.import(job).await?;
    let shard = checkpoint(&f).await?;
    let publisher = Publisher::new(
        f.db.db().clone(),
        PublishArea::open(f.build.root())?,
        signer.client.clone(),
        "/bin/false".into(),
        shard,
    );
    publisher
        .publish(f.build.target.repository_id, None)
        .await?;
    for name in [NAME, "Test_Signing.db", "Test_Signing.files"] {
        let mut bytes = download(&f, name).await?;
        if name == NAME {
            assert_eq!(bytes, PACKAGE);
        }
        let mut signature = download(&f, &format!("{name}.sig")).await?;
        let verify = |mut data: &[u8], sig: &[u8]| {
            verify_binary_detached(&mut data, sig, &key.public_key, &key.fingerprint)
        };
        verify(&bytes, &signature)?;
        signature[0] ^= 1;
        assert!(verify(&bytes, &signature).is_err());
        signature[0] ^= 1;
        bytes[0] ^= 1;
        assert!(verify(&bytes, &signature).is_err());
    }
    drop(publisher);
    signer.stop().await?;
    f.close().await
}
