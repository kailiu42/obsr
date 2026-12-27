//! P3–P7. Only a sealed snapshot can become the durable PostgreSQL pointer.

use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use obsr_db::advisory;
use obsr_db::pool::Db;
use obsr_db::publish::{
    AppliedWithdrawal, PgPublishWithdrawals, PgPublishedRepos, PublishError, PublishInputs,
    PublishState, PublishWithdrawalRepository, PublishedRepoRepository, SnapshotPublication,
};
use obsr_db::search::projection::{PgSearchProjection, ProjectionError, PublishedVersion};
use obsr_db::sign::{PgSigningKeys, SigningKeyRepository};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_filestore::{PublishArea, SealedSnapshot, SnapshotName, StagedSnapshot};
use obsr_model::types::{ProjectName, Sha256};
use obsr_storage_client::sign::SignClient;
use sqlx::PgTransaction;
use tokio::task;

use crate::metadata::{Metadata, SigningTargets};
use crate::policy::{PolicyKey, RepoFormat};
use crate::search::Facts;
use crate::select::manifest::Manifest;
use crate::select::{self, SelectionFence};
use crate::yocto::SnapshotManifest;
use crate::{sign, yocto};

pub(crate) use select::{Demand, needed};

struct Round {
    repository_id: i64,
    name: SnapshotName,
    inputs: PublishInputs,
    policy_digest: Option<Sha256>,
    signing_key: Option<PolicyKey>,
    fence: SelectionFence,
    applied: Vec<AppliedWithdrawal>,
    served_empty: bool,
}

/// A single-use publication step. The new directory belongs to this round
/// even if the publisher subsequently loses its advisory session.
#[must_use]
pub struct Snapshot<State> {
    round: Round,
    state: State,
}

impl<State> fmt::Debug for Snapshot<State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("repository_id", &self.round.repository_id)
            .field("name", &self.round.name)
            .field("inputs", &self.round.inputs)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "testing")]
impl<State> Snapshot<State> {
    /// The final directory component, including the unique nonce.
    pub fn name(&self) -> &SnapshotName {
        &self.round.name
    }

    /// Index generations captured at Stage, not at Switch.
    pub fn inputs(&self) -> &PublishInputs {
        &self.round.inputs
    }
}

/// Hard links and private provenance manifest are complete.
pub struct Staged {
    directory: StagedSnapshot,
    generator: Generator,
}

enum Generator {
    Packages(Box<Metadata>, RepoFormat),
    Yocto(yocto::StagedPublication),
}

/// Repository metadata is ready for detached signing.
pub struct MetaReady {
    directory: StagedSnapshot,
    project: ProjectName,
    targets: SigningTargets,
}

/// A verified signature and its public key have been written.
pub struct Signed {
    directory: StagedSnapshot,
    signing_key: SigningKey,
}

/// Directory contents and the final name are durable.
pub struct Sealed {
    directory: SealedSnapshot,
    signing_key: SigningKey,
}

/// PostgreSQL has committed the snapshot. Flip is a separate recovery step.
pub struct Current;

/// The sealed snapshot is no longer eligible to become current.
#[derive(Debug)]
pub struct RoundInvalidated(pub(crate) &'static str);

impl fmt::Display for RoundInvalidated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for RoundInvalidated {}

struct SigningKey {
    project: ProjectName,
    identity: sign::Identity,
}

pub(crate) async fn build(
    area: &PublishArea,
    db: &Db,
    signer: &SignClient,
    id: i64,
    generation: i64,
    createrepo: &Path,
) -> Result<()> {
    let _current = stage(area, db, id, generation)
        .await?
        .meta(createrepo)
        .await?
        .sign(signer)
        .await?
        .seal()
        .await?
        .switch(db)
        .await?;
    Ok(())
}

/// Captures a consistent PG view and links the selected results via pinned directories.
///
/// # Errors
///
/// Fails if the inputs cannot be captured or the build view no longer matches them.
pub async fn stage(
    area: &PublishArea,
    db: &Db,
    id: i64,
    generation: i64,
) -> Result<Snapshot<Staged>> {
    let selection = select::capture(area, db, id).await?;
    let area = area.clone();
    task::spawn_blocking(move || {
        let name = SnapshotName::new(generation)?;
        let directory = area.repository(id)?.stage(&name)?;
        let select::LinkedSelection {
            inputs,
            format,
            policy_digest,
            metadata,
            signing_key,
            fence,
            applied,
            served_empty,
            yocto,
        } = selection.link(&area, id, &directory)?;
        let generator = if let Some(publication) = yocto {
            Generator::Yocto(publication)
        } else {
            Generator::Packages(
                Box::new(metadata.context("missing package metadata")?),
                format,
            )
        };
        Ok(Snapshot {
            round: Round {
                repository_id: id,
                name,
                inputs,
                policy_digest,
                signing_key,
                fence,
                applied,
                served_empty,
            },
            state: Staged {
                directory,
                generator,
            },
        })
    })
    .await?
}

impl Snapshot<Staged> {
    /// Generates the metadata for the repository's captured publication policy.
    ///
    /// # Errors
    ///
    /// Fails if the generator fails, times out, or cannot write the metadata.
    pub async fn meta(self, createrepo: &Path) -> Result<Snapshot<MetaReady>> {
        let Staged {
            directory,
            generator,
        } = self.state;
        let tree = directory.tree_path();
        let (project, targets) = match generator {
            Generator::Packages(metadata, format) => {
                metadata.write(&tree, format, createrepo).await?
            }
            Generator::Yocto(publication) => (
                self.round.fence.project().clone(),
                SigningTargets::Yocto(publication.meta(tree).await?, createrepo.to_owned()),
            ),
        };
        Ok(Snapshot {
            round: self.round,
            state: MetaReady {
                directory,
                project,
                targets,
            },
        })
    }
}

impl Snapshot<MetaReady> {
    /// Signs and verifies all generated indexes under one key.
    ///
    /// # Errors
    ///
    /// Fails closed on missing keys, RPC errors and storage failures.
    pub async fn sign(self, signer: &SignClient) -> Result<Snapshot<Signed>> {
        let MetaReady {
            directory,
            project,
            targets,
        } = self.state;
        let expected = expected_key(self.round.signing_key.as_ref())?;
        let tree = directory.tree_path();
        let identity = match targets {
            SigningTargets::Repomd => sign::repomd(signer, &project, &tree)
                .await
                .context("signing repomd.xml")?,
            SigningTargets::Arch(paths) => sign::arch(signer, &project, &tree, paths)
                .await
                .context("signing pacman indexes")?,
            SigningTargets::Release => sign::release(signer, &project, &tree)
                .await
                .context("signing Release")?,
            SigningTargets::Apk(key, paths) => sign::apk(signer, &project, key, paths)
                .await
                .context("signing APK indexes")?,
            SigningTargets::Yocto(publication, createrepo) => publication
                .sign(
                    &directory,
                    &project,
                    expected.context("missing Yocto signing policy")?,
                    signer,
                    &createrepo,
                )
                .await
                .context("signing Yocto publication")?,
        };
        if let Some(expected) = expected {
            ensure!(
                identity.key_id == expected.id
                    && identity
                        .fingerprint
                        .eq_ignore_ascii_case(&expected.fingerprint),
                "repository metadata key differs from the captured publication policy"
            );
        }
        Ok(Snapshot {
            round: self.round,
            state: Signed {
                directory,
                signing_key: SigningKey { project, identity },
            },
        })
    }
}

impl Snapshot<Signed> {
    /// Durably installs the directory without replacing an existing snapshot.
    ///
    /// # Errors
    ///
    /// Fails if the staging tree disappeared or cannot be sealed.
    pub async fn seal(self) -> Result<Snapshot<Sealed>> {
        let Signed {
            directory,
            signing_key,
        } = self.state;
        let directory = task::spawn_blocking(move || directory.seal()).await??;
        Ok(Snapshot {
            round: self.round,
            state: Sealed {
                directory,
                signing_key,
            },
        })
    }
}

impl Snapshot<Sealed> {
    /// Commits the snapshot, its captured generations and withdrawal settlement together.
    ///
    /// # Errors
    ///
    /// A superseding operation returns `PublishError::StaleGeneration`. A changed
    /// checkpoint, permission, withdrawal or signing key also prevents the switch.
    pub async fn switch(self, db: &Db) -> Result<Snapshot<Current>> {
        let Snapshot { round, state } = self;
        let id = round.repository_id;
        let generation = round.name.generation();
        let snapshot = round.name.as_str();
        let version = PublishedVersion {
            repository_id: id,
            generation,
            snapshot,
        };
        let publishing = |current: &obsr_db::publish::PublishedRepo| {
            current.generation == generation && current.state == PublishState::Publishing
        };
        let check = async || {
            let row = PgPublishedRepos
                .get(&mut *db.pool().acquire().await?, id)
                .await?;
            ensure!(
                row.as_ref().is_some_and(publishing),
                PublishError::StaleGeneration
            );
            Ok::<_, anyhow::Error>(())
        };
        check().await?;
        let Sealed {
            directory,
            signing_key,
        } = state;
        let inputs = round.inputs.clone();
        let digest = round.policy_digest.clone();
        let projection = task::spawn_blocking(move || {
            match yocto::read_snapshot(&directory, &inputs, digest.as_ref())? {
                SnapshotManifest::Packages(bytes) => {
                    let manifest = Manifest::read(&bytes, &inputs, digest.as_ref())?;
                    Ok((Facts::extract(&directory, manifest)?, None))
                }
                // Deployment files do not produce entries in package search.
                SnapshotManifest::Yocto(publication) => {
                    Ok((Facts::default(), Some(publication.pins())))
                }
            }
        })
        .await?;
        let (facts, plan_pins) = match projection {
            Ok(projection) => projection,
            Err(error) => {
                check().await?;
                return Err(error);
            }
        };
        let entries = facts.entries();
        let mut projection_tx = db.pool().begin().await?;
        PgSearchProjection
            .stage_published(&mut projection_tx, version, &entries)
            .await
            .map_err(projection_error)?;
        projection_tx.commit().await?;

        let mut tx = db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        if let Some(pins) = plan_pins {
            obsr_db::yocto::publications::retain(&mut tx, id, Some((snapshot, &pins))).await?;
        }
        advisory::xact_lock(&mut tx, crate::PUBLISH_REQUEST, &id.to_string()).await?;
        let current = PgPublishedRepos
            .get(&mut tx, id)
            .await?
            .ok_or(PublishError::StaleGeneration)?;
        ensure!(publishing(&current), PublishError::StaleGeneration);
        signing_key
            .recheck(
                &mut tx,
                round.fence.project_id(),
                round.signing_key.as_ref(),
            )
            .await?;
        round
            .fence
            .recheck(&mut tx, id, &round.inputs, &current)
            .await?;
        PgSearchProjection
            .require_published_complete(&mut tx, version)
            .await
            .map_err(projection_error)?;
        if let Some(digest) = round.policy_digest.as_ref() {
            let publication = SnapshotPublication {
                snapshot,
                inputs: &round.inputs,
                served_empty: round.served_empty,
            };
            PgPublishedRepos
                .switch_snapshot_with_policy(&mut tx, id, generation, publication, digest)
                .await?;
        } else {
            PgPublishedRepos
                .switch_snapshot(
                    &mut tx,
                    id,
                    generation,
                    snapshot,
                    &round.inputs,
                    round.served_empty,
                )
                .await?;
        }
        PgPublishWithdrawals
            .settle(&mut tx, id, &round.applied, &round.inputs)
            .await?;
        tx.commit().await?;
        Ok(Snapshot {
            round,
            state: Current,
        })
    }
}

fn projection_error(error: ProjectionError) -> anyhow::Error {
    match error {
        ProjectionError::Stale => PublishError::StaleGeneration.into(),
        other => other.into(),
    }
}

fn expected_key(expected: Option<&PolicyKey>) -> Result<Option<&PolicyKey>> {
    let Some(key) = expected else {
        return Ok(None);
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    ensure!(
        key.valid
            && key.expires_at_us.is_none_or(|expiry| {
                u128::try_from(expiry).is_ok_and(|expiry| expiry > now.as_micros())
            }),
        RoundInvalidated("publication policy signing key has expired")
    );
    Ok(Some(key))
}

impl SigningKey {
    async fn recheck(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        expected: Option<&PolicyKey>,
    ) -> Result<()> {
        // Rotations and retirements lock the owning project row, including a
        // scope without a key that could shadow the formerly selected key.
        match PgProjects.lock(tx, project_id).await {
            Ok(_) => {}
            Err(ProjectError::NotFound) => {
                return Err(RoundInvalidated("publication project no longer exists").into());
            }
            Err(error) => return Err(error.into()),
        }
        for parent in self.project.parents() {
            if let Some(project) = PgProjects.get_by_name(tx, &parent.parse()?).await? {
                PgProjects.lock(tx, project.id).await?;
            }
        }
        let active = PgSigningKeys.resolve(tx, &self.project).await?;
        let active = if active.as_ref().is_some_and(|key| key.project_id.is_none()) {
            advisory::xact_lock(tx, "signing-key", "global").await?;
            PgSigningKeys.resolve(tx, &self.project).await?
        } else {
            active
        };
        let expected = expected_key(expected)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        ensure!(
            active.is_some_and(|key| {
                key.id == self.identity.key_id
                    && expected.is_none_or(|policy| {
                        key.created_at.unix_timestamp_nanos() / 1000
                            == i128::from(policy.created_at_us)
                            && key.expires_at.map(|at| at.unix_timestamp_nanos() / 1000)
                                == policy.expires_at_us.map(i128::from)
                    })
                    && key
                        .fingerprint
                        .eq_ignore_ascii_case(&self.identity.fingerprint)
                    && key.expires_at.is_none_or(|expiry| {
                        u128::try_from(expiry.unix_timestamp_nanos())
                            .is_ok_and(|expiry| expiry > now)
                    })
            }),
            RoundInvalidated("repository metadata signing key is no longer active")
        );
        Ok(())
    }
}
