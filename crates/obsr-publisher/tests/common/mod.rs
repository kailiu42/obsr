//! Real scheduler, index, volume and signer inputs shared by round and replay tests.

#[cfg(feature = "testing")]
pub mod yocto;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_db::advisory;
use obsr_db::build::binaries::{
    BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage, BinaryRepository as _, PgBinaries,
};
use obsr_db::build::prpa_state::{
    PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository as _, PrpaStateUpdate,
};
use obsr_db::build::{SchedulerEpoch, Target, resolve_target};
use obsr_db::config::{ConfigurationRepository as _, PgConfiguration};
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::pool::Db;
use obsr_db::publish::{PgPublishedRepos, PublishedRepo, PublishedRepoRepository as _};
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository as _, WrappedSecret};
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::{PackageRepository as _, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository as _};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository as _,
};
use obsr_db::tasks::{self, NewTask};
use obsr_db::testing::TestDb;
use obsr_filestore::{PublishArea, SnapshotEntry, Volume, VolumeIdentity, VolumeOptions};
use obsr_model::types::{
    Attempt, JobId, MultibuildName, PackageCode, Producer, Prpa, RepoStateCode,
};
use obsr_storage_client::sign::{proto::SignatureType, testing::TestSigner};
use pgp::composed::{Deserializable as _, DetachedSignature, SignedPublicKey};
use rpm::{
    Header, HeaderEntry, IndexData, IndexSignatureTag as Tag, PackageMetadata, RpmFormat,
    SignatureHeaderBuilder,
};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use time::OffsetDateTime;

use super::Publisher;

// EventConsumer only releases events below the cluster-wide snapshot xmin.
// Even an unrelated database's concurrent transaction can hold it back.
#[cfg(feature = "testing")]
pub async fn deliver(
    publisher: &Publisher,
    consumer: &obsr_db::events::EventConsumer,
    expected: usize,
) -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut received = 0;
        while received < expected {
            received += obsr_publisher::testing::consume(publisher, consumer).await?;
        }
        anyhow::ensure!(
            received == expected,
            "received {received} events instead of {expected}"
        );
        Ok(())
    })
    .await
    .context("waiting for the outbox watermark")?
}

pub async fn publication_checkpoint(
    f: &Fixture,
    [recipe, binary, repository]: [&str; 3],
) -> Result<(serde_json::Value, obsr_model::types::Sha256)> {
    let mut conn = f.db().pool().acquire().await?;
    let project = PgProjects
        .get_by_name(&mut conn, &PROJECT.parse()?)
        .await?
        .context("fixture project")?;
    let meta = PgProjects.load_meta(&mut conn, project.id).await?;
    let key = PgSigningKeys
        .resolve(&mut conn, &project.name)
        .await?
        .context("fixture signing key")?;
    let architectures: BTreeMap<_, _> = f
        .architectures()
        .map(|arch| {
            (
                arch,
                json!({
                    "access": true,
                    "assetsurl": [],
                    "binarydownload": true,
                    "packages": {},
                    "patterntype": [],
                    "publish": true,
                    "publishfilter": [],
                    "publishflags": [],
                    "registryurl": [],
                    "repotype": [],
                    "repourl": [],
                    "sourceaccess": true,
                }),
            )
        })
        .collect();
    let micros = |instant: OffsetDateTime| {
        instant.unix_timestamp() * 1_000_000 + i64::from(instant.microsecond())
    };
    let mut policy = json!({
        "architectures": architectures,
        "format": {"binary": binary, "recipe": recipe, "repository": repository},
        "key": {
            "created_at_us": micros(key.created_at),
            "expires_at_us": key.expires_at.map(micros),
            "fingerprint": key.fingerprint.to_ascii_lowercase(),
            "id": key.id,
            "valid": true,
        },
        "title": meta.fields.title,
        "version": 1,
    });
    policy.sort_all_objects();
    let digest: obsr_model::types::Sha256 =
        hex::encode(Sha256::digest(serde_json::to_vec(&policy)?)).parse()?;
    let checkpoint = json!({"publication_policy": policy, "policy_digest": digest});
    Ok((checkpoint, digest))
}

pub const X86: &str = "x86_64";
pub const ARM: &str = "aarch64";
pub const PROJECT: &str = "Test:Core";
pub const REPO: &str = "standard";
pub const PACKAGE: &str = "obsr-repostore-fixture";
pub const FIRST: &str = "obsr-repostore-fixture-1-1.noarch.rpm";
pub const SECOND: &str = "obsr-repostore-fixture-2-1.noarch.rpm";
pub const RPM1: &[u8] = include_bytes!("../../../obsr-repostore/tests/data/fixture-1.rpm");
pub const RPM2: &[u8] = include_bytes!("../../../obsr-repostore/tests/data/fixture-2.rpm");

fn rpm_fixture(version: u8) -> Result<(&'static str, &'static [u8])> {
    match version {
        1 => Ok((FIRST, RPM1)),
        2 => Ok((SECOND, RPM2)),
        _ => bail!("no fixture for version {version}"),
    }
}

async fn register_signer(db: &Db, project_id: i64, signer: &TestSigner) -> Result<()> {
    // The loopback server does not read PostgreSQL. Register its real
    // public identity so that switch exercises the production key fence.
    let key = signer
        .client()
        .prepare(PROJECT, SignatureType::Binary, None)
        .await?;
    let mut tx = db.pool().begin().await?;
    let active = PgSigningKeys
        .create_or_replace(
            &mut tx,
            Some(project_id),
            &NewSigningKey {
                fingerprint: key.fingerprint(),
                algorithm: "rsa",
                key_size: 2048,
                user_id: "OBSR test signing key <signer@example.invalid>",
                public_key: signer.public_key(),
                ssl_certificate: None,
                expires_at: None,
            },
            &WrappedSecret::new("unused-loopback".into(), Vec::new()),
        )
        .await?;
    assert_eq!(
        active.id,
        key.key_id(),
        "the fixture signer and database must agree on key identity"
    );
    tx.commit().await?;
    Ok(())
}

pub type PackageResults<'a> = (&'a str, &'a [(&'a str, &'a [u8])]);

pub struct Fixture {
    pub pg: TestDb,
    pub id: i64,
    pub shard_id: i64,
    pub package_id: i64,
    pub publisher: Publisher,
    pub signer: TestSigner,
    pub tool: PathBuf,
    pub area: PublishArea,
    project_id: i64,
    leaders: BTreeMap<&'static str, Leadership>,
    volume: Volume,
    dir: TempDir,
}

impl Fixture {
    pub async fn start() -> Result<Self> {
        Self::start_with_arches(&[X86, ARM]).await
    }

    pub async fn start_with_arches(arches: &[&'static str]) -> Result<Self> {
        let first = arches.first().context("fixture needs an architecture")?;
        let architectures = arches
            .iter()
            .map(|arch| arch.parse())
            .collect::<Result<Vec<_>, _>>()?;
        let pg = TestDb::start().await;
        let db = pg.db();
        let mut tx = db.pool().begin().await?;
        for (kind, url) in [
            (ShardKind::Src, "https://src.test"),
            (ShardKind::Repo, "https://repo.test"),
        ] {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind,
                        name: "main",
                        internal_url: url,
                        external_url: url,
                        default: ShardDefault::Promote,
                    },
                )
                .await?;
        }
        let project = PgProjects.create(&mut tx, &PROJECT.parse()?).await?;
        PgProjects
            .replace_meta(
                &mut tx,
                project.id,
                &ProjectMetaSpec {
                    children: ProjectMetaChildren {
                        repositories: vec![RepositorySpec {
                            name: REPO.parse()?,
                            rebuild: None,
                            block: None,
                            linked_build: None,
                            paths: vec![],
                            architectures,
                        }],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await?;
        let package_id = PgPackages
            .create(&mut tx, project.id, &PACKAGE.parse()?)
            .await?
            .id;
        let id = resolve_target(
            &mut tx,
            &Prpa::new(PROJECT.parse()?, REPO.parse()?, first.parse()?),
        )
        .await?
        .context("configured repository")?
        .repository_id;
        let mut settings = PgConfiguration.get(&mut tx).await?;
        settings.download_url = Some("https://download.test/repositories".into());
        PgConfiguration.update(&mut tx, &settings).await?;
        tx.commit().await?;

        let mut leaders = BTreeMap::new();
        for &arch in arches {
            let name = SchedulerEpoch::election_name(&arch.parse()?);
            let leader = LeaderElector::new(db)
                .acquire(&name, "publisher-test")
                .await?
                .context("own scheduler leadership")?;
            leaders.insert(arch, leader);
        }
        let dir = tempfile::tempdir()?;
        let volume = Volume::open(
            dir.path(),
            VolumeIdentity::new("repo", "main"),
            VolumeOptions::default(),
        )
        .await?;
        let area = PublishArea::open(dir.path())?;
        let signer = TestSigner::new().await?;
        register_signer(db, project.id, &signer).await?;
        // Deterministic generator for fault schedules, not a substitute for the
        // createrepo integration test. Never recreate a tree removed by GC.
        let tool = dir.path().join("generate");
        fs::write(
            &tool,
            r#"#!/bin/sh
set -eu
for tree do :; done
cd "$tree"
mkdir repodata
printf '<repomd>%s</repomd>\n' "$tree" >repodata/repomd.xml
"#,
        )?;
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
        let shard_id = project.repo_shard_id;
        let publisher = Publisher::new(
            db.clone(),
            area.clone(),
            signer.client(),
            tool.clone(),
            shard_id,
        );
        Ok(Self {
            pg,
            id,
            shard_id,
            package_id,
            publisher,
            signer,
            tool,
            area,
            project_id: project.id,
            leaders,
            volume,
            dir,
        })
    }

    pub fn architectures(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.leaders.keys().copied()
    }

    pub fn volume(&self) -> &Volume {
        &self.volume
    }

    pub fn db(&self) -> &Db {
        self.pg.db()
    }

    pub fn with_tool(&self, tool: impl Into<PathBuf>) -> Publisher {
        Publisher::new(
            self.db().clone(),
            self.area.clone(),
            self.signer.client(),
            tool.into(),
            self.shard_id,
        )
    }

    /// Rotates the key in PostgreSQL and rebuilds the publisher with the matching signer.
    pub async fn replace_signer(&mut self, signer: TestSigner) -> Result<()> {
        register_signer(self.db(), self.project_id, &signer).await?;
        self.signer = signer;
        self.publisher = self.with_tool(self.tool.clone());
        Ok(())
    }

    pub fn prpa(&self, arch: &str) -> Result<Prpa> {
        Ok(Prpa::new(PROJECT.parse()?, REPO.parse()?, arch.parse()?))
    }

    pub fn target(&self, arch: &str) -> Result<Target> {
        Ok(Target {
            repository_id: self.id,
            arch: arch.parse()?,
        })
    }

    pub fn build(&self, arch: &str) -> PathBuf {
        self.package_view(arch, PACKAGE)
    }

    fn package_view(&self, arch: &str, package: &str) -> PathBuf {
        self.dir
            .path()
            .join(format!("build/{}/{arch}/{package}", self.id))
    }

    pub fn root(&self) -> PathBuf {
        self.dir.path().join(format!("published/{}", self.id))
    }

    pub fn current(&self) -> Result<PathBuf> {
        Ok(self
            .root()
            .join(fs::read_link(self.root().join("current"))?))
    }

    pub async fn snapshots(&self) -> Result<Vec<SnapshotEntry>> {
        Ok(self.area.repository(self.id)?.lock().await?.snapshots()?)
    }

    pub async fn row(&self) -> Result<Option<PublishedRepo>> {
        let mut conn = self.db().pool().acquire().await?;
        Ok(PgPublishedRepos.get(&mut conn, self.id).await?)
    }

    pub async fn status(&self) -> Result<PublishedRepo> {
        self.row().await?.context("published_repos row")
    }

    pub fn legacy_manifest(&self) -> Result<serde_json::Value> {
        let bytes = fs::read(self.current()?.join("manifest.json"))?;
        let mut manifest: serde_json::Value = serde_json::from_slice(&bytes)?;
        manifest["version"] = 1.into();
        let fields = manifest.as_object_mut().context("manifest")?;
        fields.remove("repository");
        fields.remove("paths");
        for group in manifest["groups"].as_array_mut().context("groups")? {
            group.as_object_mut().context("group")?.remove("provenance");
        }
        Ok(manifest)
    }

    pub async fn import(&self, arch: &str, version: u8) -> Result<i64> {
        let (name, bytes) = rpm_fixture(version)?;
        self.replace(arch, version, &[(name, bytes)], RepoStateCode::Finished)
            .await
    }

    /// Imports the fixture RPM with its original main header signed by the live fixture key.
    pub async fn import_signed(&self, arch: &str, version: u8) -> Result<i64> {
        let (name, bytes) = rpm_fixture(version)?;
        let mut input = bytes;
        let mut metadata = PackageMetadata::parse(&mut input)?;
        let offsets = metadata.get_package_segment_offsets();
        let header = &bytes[offsets.header as usize..offsets.payload as usize];
        let client = self.signer.client();
        let packet = client
            .prepare(
                PROJECT,
                SignatureType::Binary,
                Some(metadata.get_build_time()?.try_into()?),
            )
            .await?
            .digest(header)?
            .sign(&client)
            .await?
            .to_binary()?;
        let unsigned = SignatureHeaderBuilder::from_existing(&metadata.signature)?
            .format(RpmFormat::V4)
            .clear_signatures()
            .calculate_digests(header)
            .build()?;
        let signature_tags = [
            HeaderEntry::new(
                Tag::RPMSIGTAG_OPENPGP.into(),
                IndexData::StringArray(vec![STANDARD.encode(&packet)]),
            ),
            HeaderEntry::new(Tag::RPMSIGTAG_RSA.into(), IndexData::Bin(packet)),
        ];
        metadata.signature = Header::from_entries(
            unsigned
                .get_all_entries()?
                .into_iter()
                .filter(|(tag, _)| *tag != u32::from(Tag::HEADER_SIGNATURES))
                .map(|(tag, data)| HeaderEntry::new(tag, data))
                .chain(signature_tags),
            Tag::HEADER_SIGNATURES,
        );
        let offsets = metadata.get_package_segment_offsets();
        let mut signed = Vec::with_capacity(offsets.payload as usize + input.len());
        metadata.write(&mut signed)?;
        ensure!(
            &signed[offsets.header as usize..] == header,
            "fixture signing changed the main header"
        );
        signed.extend_from_slice(input);
        self.replace(arch, version, &[(name, &signed)], RepoStateCode::Finished)
            .await
    }

    pub async fn replace(
        &self,
        arch: &str,
        version: u8,
        results: &[(&str, &[u8])],
        state: RepoStateCode,
    ) -> Result<i64> {
        self.replace_packages(arch, version, &[(PACKAGE, results)], state)
            .await
    }

    pub async fn replace_packages(
        &self,
        arch: &str,
        version: u8,
        results: &[PackageResults<'_>],
        state: RepoStateCode,
    ) -> Result<i64> {
        self.replace_classified(arch, version, results, state, &[])
            .await
    }

    pub async fn replace_classified(
        &self,
        arch: &str,
        version: u8,
        results: &[PackageResults<'_>],
        state: RepoStateCode,
        other: &[&str],
    ) -> Result<i64> {
        let target = self.target(arch)?;
        let mut tx = self.db().pool().begin().await?;
        let mut generation = None;
        let mut packages = BTreeMap::new();
        for &(package, results) in results {
            let job_id: i64 =
                sqlx::query_scalar("SELECT nextval(pg_get_serial_sequence('build_jobs', 'id'))")
                    .fetch_one(&mut *tx)
                    .await?;
            let view = self.package_view(arch, package);
            // Never overwrite an inode that may be linked into an immutable snapshot.
            if view.try_exists()? {
                fs::remove_dir_all(&view)?;
            }
            fs::create_dir_all(&view)?;
            fs::write(view.join(".job"), format!("{job_id}/1"))?;
            let mut files = Vec::with_capacity(results.len());
            for &(filename, bytes) in results {
                fs::write(view.join(filename), bytes)?;
                files.push(BinaryFile {
                    filename: filename.parse()?,
                    kind: if filename.ends_with(".sig") || other.contains(&filename) {
                        BinaryKind::Other
                    } else {
                        BinaryKind::Package(Box::new(BinaryPackage {
                            name: PACKAGE.into(),
                            epoch: 0,
                            version: version.to_string(),
                            release: "1".into(),
                            arch: "noarch".parse()?,
                            hdrmd5: "ab00ab00ab00ab00ab00ab00ab00ab00".parse()?,
                            deps: Default::default(),
                        }))
                    },
                    sha256: hex::encode(Sha256::digest(bytes)).try_into()?,
                    size: bytes.len().try_into()?,
                    mtime: OffsetDateTime::UNIX_EPOCH,
                    origin: BinaryOrigin::Job {
                        id: JobId::new(job_id),
                        attempt: Attempt::new(1),
                    },
                });
            }
            let package: MultibuildName = package.parse()?;
            generation = Some(
                PgBinaries
                    .replace_package_results(
                        &mut tx,
                        &target,
                        &Producer::Package(package.clone()),
                        &files,
                        None,
                    )
                    .await?,
            );
            // The publisher fixture starts after import; record the exact final
            // file receipts an import transaction would have persisted.
            sqlx::query(
                "INSERT INTO binary_provenance
                    (binary_id, repository_id, arch, producer, package_id, job_id, job_attempt, sha256, size)
                 SELECT b.id, b.repository_id, b.arch, b.package_name, k.id,
                        b.job_id, b.job_attempt, b.sha256, b.size
                 FROM binaries b JOIN repositories r ON r.id = b.repository_id
                 JOIN packages k ON k.project_id = r.project_id AND k.deleted_at IS NULL
                     AND k.name = split_part(b.package_name, ':', 1)
                 WHERE b.repository_id = $1 AND b.arch = $2 AND b.package_name = $3 AND b.job_id = $4",
            )
            .bind(target.repository_id)
            .bind(target.arch.as_str())
            .bind(package.as_str())
            .bind(job_id)
            .execute(&mut *tx)
            .await?;
            packages.insert(
                package,
                PackageStatus {
                    code: PackageCode::Succeeded,
                    details: None,
                },
            );
        }
        let generation = generation.context("at least one package result")?;
        PgPrpaState
            .store_if_changed(
                &mut tx,
                &SchedulerEpoch {
                    arch: target.arch.clone(),
                    epoch: self.leaders[arch].epoch(),
                },
                &target,
                &PrpaStateUpdate {
                    state,
                    details: None,
                    dirty: false,
                    packstatus: PackStatusSnapshot {
                        format: 1,
                        packages,
                    },
                    lastcheck: Some(json!({"published_generation": generation})),
                },
            )
            .await?;
        tx.commit().await?;
        Ok(generation)
    }

    pub fn queue(&self) -> String {
        format!("publish:{}", self.shard_id)
    }

    pub async fn unpublish(&self, enqueue: bool) -> Result<i64> {
        let mut tx = self.db().pool().begin().await?;
        advisory::xact_lock(&mut tx, "publish-request", &self.id.to_string()).await?;
        let row = PgPublishedRepos
            .get(&mut tx, self.id)
            .await?
            .context("publication to withdraw")?;
        let generation = PgPublishedRepos
            .unpublish(&mut tx, self.id, row.generation)
            .await?;
        if enqueue {
            tasks::enqueue(
                &mut tx,
                &NewTask::new(
                    &self.queue(),
                    "reconcile",
                    &json!({"repository_id": self.id}),
                ),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(generation)
    }

    pub async fn close(self) {
        drop(self.leaders);
        self.pg.close().await;
    }
}

pub fn verify_metadata(tree: &Path) -> Result<()> {
    let data = tree.join("repodata");
    let xml = fs::read(data.join("repomd.xml"))?;
    let (sig, _) =
        DetachedSignature::from_string(&fs::read_to_string(data.join("repomd.xml.asc"))?)?;
    let (key, _) = SignedPublicKey::from_string(&fs::read_to_string(data.join("repomd.xml.key"))?)?;
    sig.verify(&key.primary_key, &xml)?;
    Ok(())
}

pub fn verify_rpm(bytes: &[u8], public_key: &str) -> Result<()> {
    let mut input = bytes;
    let metadata = PackageMetadata::parse(&mut input)?;
    let offsets = metadata.get_package_segment_offsets();
    let packets = metadata.raw_signatures()?;
    let [packet] = packets.as_slice() else {
        bail!("expected one RPM signature, found {}", packets.len());
    };
    let (key, _) = SignedPublicKey::from_string(public_key)?;
    DetachedSignature::from_bytes(packet.as_ref())?.verify(
        &key.primary_key,
        &bytes[offsets.header as usize..offsets.payload as usize],
    )?;
    Ok(())
}
