use std::collections::BTreeMap;

use anyhow::{Context, Result};
use axum::body::{Body, to_bytes};
use axum::http::{Request, Response, StatusCode};
use obsr_db::build::SchedulerEpoch;
use obsr_db::build::binaries::{BinaryRepository as _, PgBinaries};
use obsr_db::build::prpa_state::{
    PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository as _, PrpaStateUpdate,
};
use obsr_db::leader::Leadership;
use obsr_db::sign::{PgSigningKeys, SigningKeyRepository as _};
use obsr_db::source::projects::{PgProjects, ProjectRepository as _};
use obsr_filestore::PublishArea;
use obsr_model::types::{PackageCode, RepoStateCode};
use obsr_publisher::Publisher;
use obsr_storage_client::sign::SignClient;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tower::ServiceExt as _;

use super::{ARCH, Fixture, PROJECT, REPO};
use crate::build_fixture::hex;

enum DebianPolicy<'a> {
    Unrestricted,
    SourceAccessDisabled,
    PublishFilter(&'a str),
}

impl Fixture {
    pub(crate) async fn publish_debian(
        &self,
        client: &SignClient,
        files: &[(&str, &[u8])],
    ) -> Result<()> {
        self.publish_debian_with_policy(client, files, DebianPolicy::Unrestricted)
            .await
    }

    pub(crate) async fn publish_debian_without_source_access(
        &self,
        client: &SignClient,
        files: &[(&str, &[u8])],
    ) -> Result<()> {
        self.publish_debian_with_policy(client, files, DebianPolicy::SourceAccessDisabled)
            .await
    }

    pub(crate) async fn publish_debian_with_filter(
        &self,
        client: &SignClient,
        files: &[(&str, &[u8])],
        pattern: &str,
    ) -> Result<()> {
        self.publish_debian_with_policy(client, files, DebianPolicy::PublishFilter(pattern))
            .await
    }

    async fn publish_debian_with_policy(
        &self,
        client: &SignClient,
        files: &[(&str, &[u8])],
        policy: DebianPolicy<'_>,
    ) -> Result<()> {
        let leader = self.build.scheduling_leadership().await?;
        let job = self.build.commit(files, false, &leader, None).await?;
        self.import(job).await?;
        let shard = self.mark_debian_ready(&leader, policy).await?;
        let publisher = Publisher::new(
            self.db.db().clone(),
            PublishArea::open(self.build.root())?,
            client.clone(),
            "/bin/false".into(),
            shard,
        );
        publisher
            .publish(self.build.target.repository_id, None)
            .await
    }

    // Model the scheduler's finished checkpoint over the imported build and actual key.
    async fn mark_debian_ready(&self, leader: &Leadership, rules: DebianPolicy<'_>) -> Result<i64> {
        let db = self.db.db();
        let arch = &self.build.target.arch;
        let mut tx = db.pool().begin().await?;
        let project = PgProjects
            .get_by_name(&mut tx, &PROJECT.parse()?)
            .await?
            .context("fixture project")?;
        let meta = PgProjects.load_meta(&mut tx, project.id).await?;
        let key = PgSigningKeys
            .resolve(&mut tx, &project.name)
            .await?
            .context("fixture signing key")?;
        let generation = PgBinaries
            .full_generation(&mut tx, &self.build.target)
            .await?;
        let publishfilter = match rules {
            DebianPolicy::PublishFilter(pattern) => json!([pattern.as_bytes()]),
            _ => json!([]),
        };
        let architectures = BTreeMap::from([(
            ARCH,
            json!({
                "access": true,
                "assetsurl": [],
                "binarydownload": true,
                "packages": {},
                "patterntype": [],
                "publish": true,
                "publishfilter": publishfilter,
                "publishflags": [],
                "registryurl": [],
                "repotype": [],
                "repourl": [],
                "sourceaccess": !matches!(rules, DebianPolicy::SourceAccessDisabled),
            }),
        )]);
        let mut policy = json!({
            "architectures": architectures,
            "format": {"binary": "deb", "recipe": "dsc", "repository": "debian"},
            "key": {
                "created_at_us": key.created_at.unix_timestamp()
                    * 1_000_000 + i64::from(key.created_at.microsecond()),
                "expires_at_us": key.expires_at.map(|at| {
                    at.unix_timestamp() * 1_000_000 + i64::from(at.microsecond())
                }),
                "fingerprint": key.fingerprint.to_ascii_lowercase(),
                "id": key.id,
                "valid": true,
            },
            "title": meta.fields.title,
            "version": 1,
        });
        policy.sort_all_objects();
        let digest = hex(&Sha256::digest(serde_json::to_vec(&policy)?));
        PgPrpaState
            .store_if_changed(
                &mut tx,
                &SchedulerEpoch {
                    arch: arch.clone(),
                    epoch: leader.epoch(),
                },
                &self.build.target,
                &PrpaStateUpdate {
                    state: RepoStateCode::Finished,
                    details: None,
                    dirty: false,
                    packstatus: PackStatusSnapshot {
                        format: 1,
                        packages: BTreeMap::from([(
                            self.build.package.clone(),
                            PackageStatus {
                                code: PackageCode::Succeeded,
                                details: None,
                            },
                        )]),
                    },
                    lastcheck: Some(json!({
                        "published_generation": generation,
                        "publication_policy": policy,
                        "policy_digest": digest,
                    })),
                },
            )
            .await?;
        tx.commit().await?;
        Ok(project.repo_shard_id)
    }

    pub(crate) async fn published_bytes(&self, name: &str) -> Result<axum::body::Bytes> {
        let response = self.published_response(name).await?;
        assert_eq!(response.status(), StatusCode::OK, "published {name}");
        Ok(to_bytes(response.into_body(), 2 * 1024 * 1024).await?)
    }

    pub(crate) async fn assert_not_published(&self, name: &str) -> Result<()> {
        let response = self.published_response(name).await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "published {name}");
        Ok(())
    }

    async fn published_response(&self, name: &str) -> Result<Response<Body>> {
        let request = Request::get(format!("/repositories/Test:/Signing/{REPO}/{name}"))
            .body(Body::empty())?;
        Ok(self.store.router().oneshot(request).await?)
    }
}
