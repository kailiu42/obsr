use anyhow::{Result, ensure};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, header};
use obsr_db::auth::users::{OidcIdentity, PgUsers, UserProfile, UserRepository as _};
use obsr_db::build::transfers::{PreparedFile, PreparedTree};
use obsr_db::source::revisions::{
    NewRevision, PgSources, SourceRepository as _, SourceRevision, TreeEntry,
};
use obsr_model::types::{Login, ProjectName, Rev};
use obsr_repostore::Repostore;
use obsr_storage_client::BlobInfo;
use sqlx::PgTransaction;
use tower::ServiceExt as _;

use crate::build_fixture::Build;

pub(crate) const RPM: (&str, &[u8]) = (
    "fixture-1.rpm",
    include_bytes!("../../../obsr-repostore/tests/data/fixture-1.rpm"),
);
pub(crate) const SPEC: &[u8] = b"Name: package\nVersion: 1\nRelease: 1\n";

pub(crate) async fn add_actor(tx: &mut PgTransaction<'_>) -> Result<Login> {
    let actor = "releaser".parse()?;
    PgUsers
        .login_upsert(
            tx,
            OidcIdentity {
                issuer: "https://issuer.test",
                subject: "release-contract",
            },
            &actor,
            UserProfile::default(),
        )
        .await?;
    Ok(actor)
}

pub(crate) async fn seed(
    source: &Router,
    store: &Repostore,
    build: &Build,
    project: &ProjectName,
    actor: &Login,
    token: &str,
) -> Result<(SourceRevision, PreparedFile)> {
    let filename = "package.spec".parse()?;
    let response = source
        .clone()
        .oneshot(
            Request::put(format!("/v1/src/{project}/{}/{filename}", build.package))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(SPEC))?,
        )
        .await?;
    ensure!(
        response.status().is_success(),
        "upload source: {}",
        response.status()
    );
    let blob: BlobInfo = serde_json::from_slice(&to_bytes(response.into_body(), 1024).await?)?;
    let file = PreparedFile {
        name: filename,
        md5: blob.md5,
        sha256: blob.sha256,
        size: blob.size,
    };
    let srcmd5 = PreparedTree::content_digest(std::slice::from_ref(&file))?;
    let mut tx = build.db.pool().begin().await?;
    PgSources
        .put_tree(
            &mut tx,
            build.package_id,
            &srcmd5,
            &[TreeEntry::from(&file)],
        )
        .await?;
    let revision = PgSources
        .insert_revision(
            &mut tx,
            build.package_id,
            NewRevision {
                rev: Rev::new(1),
                vrev: None,
                srcmd5: &srcmd5,
                version: Some("1"),
                user_login: actor,
                comment: None,
                request_id: None,
            },
            None,
        )
        .await?;
    tx.commit().await?;
    let leader = build.scheduling_leadership().await?;
    let job = build
        .commit(&[RPM], false, &leader, Some((&srcmd5, &"1".parse()?)))
        .await?;
    build.import(store, job).await?;
    Ok((revision, file))
}
